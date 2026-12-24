// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The record that the two nodes of a pair have heard each other (docs/HA-REPLICATION.md, "Forming a pair, and taking over by hand"): with it a node that starts and does not
// hear its peer may power it off; without it the peer may be a healthy node that is still being set up, and the node waits for a person. What counts is a round
// trip, proved by the tracker with the key of the pair.
//
// The record holds no fact, only codes made with the key of the pair: one over the id of this node, which is the pair, one over the machine that the fence powers
// off, and one for each of the two paths over its addresses. A new key makes other codes, so an old record does not count for a new pair. With a fence the code of
// the machine counts too: another machine behind it is not powered off before the nodes have heard each other. Without a fence it does not: a fence that is taken
// out does not make a new pair.
//
// Both paths have to be proven, each on the addresses that it has now (owner, 2026-12-23). An address that somebody typed wrong makes a healthy peer silent, and when
// only one path is good, the loss of that one looks like a dead peer. A packet counts only from exactly the address of the peer to exactly the one of this node
// (transport.go), so one that was heard shows that both ends of its path are right.
//
// The file is in the service's own folder and is never replicated: what one node heard says nothing about what the other did.

const (
	pairRecordLabel = "osbc-ha-pair-heard-v2"
	pairRecordHead  = "pair-heard-v2 "
	pairRecordOld   = "pair-heard-v1 " // it had no addresses
	notProven       = "-"
)

var pairRecordRe = regexp.MustCompile(`^` + pairRecordHead + `[0-9a-f]{64}( ([0-9a-f]{64}|-)){3}\n$`)

// PairMemory is what a node uses to remember that its pair has formed.
type PairMemory interface {
	Formed() bool
	Why() string              // why it is not formed, for the alarm; empty when it is
	Proved() [2]bool          // on which paths the two nodes have heard each other, with the addresses of now
	Keep(heard [2]bool) error // writes down on which paths the peer is heard now (none: only what has to be taken out)
	Forget()                  // the peer goes to other addresses: no path is proven any more. Keep writes it down
	Stale() bool              // the file still claims what is not so any more
}

// pairClaims is what the record says: the codes of the machine and of the paths, or notProven.
type pairClaims struct {
	machine string
	paths   [2]string
}

// PairRecord is the file.
type PairRecord struct {
	path   string
	pair   string // the code of the pair
	now    pairClaims
	has    pairClaims // what is proven, and what the file says as long as it is not stale
	names  [2]string  // the paths with their addresses, for a person
	fence  bool
	inFile string
	why    string // why the file counts for nothing
	// foreign: the file is of another pair. It is taken out too: with the key of before it would count again, whatever the peer did meanwhile
	foreign bool
	replace func(d *os.Root, name, content string) error
	left    bool // the peer said that it goes to other addresses
}

// pairCode is a code over a value, made with the key of the pair for one node.
func pairCode(key []byte, node int, what, of string) string {
	m := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(m, "%s|%s|%d|%s", pairRecordLabel, what, node, of)
	return hex.EncodeToString(m.Sum(nil))
}

// fencedMachine is the machine that the fence powers off (empty: there is no fence).
func (r Runtime) fencedMachine() string {
	if r.Fence == nil {
		return ""
	}
	return strings.ToLower(r.Fence.SystemGUID + r.Fence.SystemUUID) // one of the two is set, by the method
}

// pathEnds is a path by its addresses. The port is a constant of the program: a release with another one would not hear one with this one.
func pathEnds(p RuntimePath) string { return fmt.Sprintf("%s|%s|%d", p.Local, p.Peer, HeartbeatPort) }

// OpenPairRecord reads the record at path for this pair. It never fails: a record that is missing, damaged or of another pair is "not formed", with the reason.
func OpenPairRecord(path string, key []byte, rt Runtime) *PairRecord {
	code := func(what, of string) string { return pairCode(key, rt.NodeID, what, of) }
	r := &PairRecord{path: path, replace: replaceFile, pair: code("pair", ""), fence: rt.Fence != nil, has: pairClaims{notProven, [2]string{notProven, notProven}},
		now:   pairClaims{code("machine", rt.fencedMachine()), [2]string{code("link", pathEnds(rt.Link)), code("second", pathEnds(rt.Second))}},
		names: [2]string{fmt.Sprintf("the HA link (%s to %s)", rt.Link.Local, rt.Link.Peer), fmt.Sprintf("the second path (%s to %s)", rt.Second.Local, rt.Second.Peer)}}
	got, err := readPairRecord(path)
	f := strings.Fields(got)
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.why = "there is no record that the two nodes ever heard each other"
	case err != nil:
		r.why = "the record that the two nodes heard each other cannot be used (" + oneLine(err.Error()) + ")"
	case strings.HasPrefix(got, pairRecordOld):
		r.why = "the record that the two nodes heard each other is of an earlier version, which did not say on which addresses"
	case !pairRecordRe.MatchString(got) || !hmac.Equal([]byte(f[1]), []byte(r.pair)):
		r.why, r.foreign = "the record that two nodes heard each other is damaged or of another pair (another key)", true
	default:
		r.inFile, r.has.machine = got, f[2]
		for i, want := range r.now.paths {
			if hmac.Equal([]byte(f[3+i]), []byte(want)) {
				r.has.paths[i] = want
			}
		}
	}
	return r
}

func readPairRecord(path string) (string, error) {
	r, err := openDir(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = r.Close() }()
	f, err := openNoLink(r, filepath.Base(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || !ownedByUs(fi) || fi.Mode().Perm()&0o022 != 0 {
		return "", errors.New("it is not a regular file owned by the service and closed to others")
	}
	b, err := io.ReadAll(io.LimitReader(f, 512))
	return string(b), err
}

func (r *PairRecord) line(c pairClaims) string {
	return pairRecordHead + strings.Join([]string{r.pair, c.machine, c.paths[0], c.paths[1]}, " ") + "\n"
}

// Proved says on which paths the two nodes have heard each other, with the addresses of now.
func (r *PairRecord) Proved() [2]bool {
	return [2]bool{r.has.paths[0] == r.now.paths[0], r.has.paths[1] == r.now.paths[1]}
}

// Formed says whether the two nodes of this pair have heard each other on the addresses of both paths, and since the machine behind the fence is there.
func (r *PairRecord) Formed() bool {
	return r.why == "" && r.has.paths == r.now.paths && (!r.fence || r.has.machine == r.now.machine)
}

// Stale says whether the file still claims what is not so any more. It is taken out when it is seen: the peer may make the same change while this node goes back to the
// addresses of before, which would then count as proven.
func (r *PairRecord) Stale() bool { return r.foreign || r.inFile != "" && r.inFile != r.line(r.has) }

// Why says why the pair is not formed.
func (r *PairRecord) Why() string {
	if r.Formed() {
		return ""
	}
	if r.why != "" {
		return r.why
	}
	var missing []string
	for i, ok := range r.Proved() {
		if !ok {
			missing = append(missing, r.names[i])
		}
	}
	switch {
	case missing == nil:
		return "the two nodes heard each other, but not since there is another machine behind the fence (or a fence at all)"
	case r.left:
		return "the other node said that it starts again on other addresses, and since then the two nodes have not heard each other on the addresses of " + strings.Join(missing, " and ")
	}
	return "the two nodes have not heard each other on the addresses that are set now for " + strings.Join(missing, " and ")
}

// Forget is for a peer that goes to other addresses.
func (r *PairRecord) Forget() { r.has.paths, r.left = [2]string{notProven, notProven}, true }

// Keep writes the record, durably, when there is something new: on which paths the peer is heard now. When it cannot write, nothing new counts, and a record that is
// stale is deleted: a start must not find it.
func (r *PairRecord) Keep(heard [2]bool) error {
	c := r.has
	any := heard[0] || heard[1]
	if any {
		c.machine = r.now.machine
	}
	for i, h := range heard {
		if h {
			c.paths[i] = r.now.paths[i]
		}
	}
	line := r.line(c)
	if line == r.inFile || (r.inFile == "" && !any && !r.foreign) { // a file that counts for nothing claims nothing
		return nil
	}
	d, err := openDir(filepath.Dir(r.path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	name := filepath.Base(r.path)
	if err := r.replace(d, name, line); err != nil {
		if got, rerr := readPairRecord(r.path); rerr == nil && got == line { // it is there: only the flush of the folder failed
			r.inFile, r.foreign = line, false
		}
		if r.Stale() && d.Remove(name) == nil {
			r.inFile, r.foreign = "", false
			if serr := syncRoot(d); serr != nil {
				err = errors.Join(err, serr)
			}
		}
		return err
	}
	r.has, r.inFile, r.foreign = c, line, false
	if any {
		r.why, r.left = "", false
	}
	return nil
}
