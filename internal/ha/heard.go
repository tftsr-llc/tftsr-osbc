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
// trip on either path, proved by the tracker with the key of the pair.
//
// The record holds no fact, only two codes made with the key of the pair: one over the id of this node, which is the pair, and one over the machine that the fence
// powers off as well. A new key makes other codes, so an old record does not count for a new pair. With a fence both codes count: another machine behind it is not
// powered off before the nodes have heard each other. Without a fence only the first counts: a fence that is taken out does not make a new pair. The file is in the service's own folder and is never replicated:
// what one node heard says nothing about what the other did.

const (
	pairRecordLabel = "osbc-ha-pair-heard-v1"
	pairRecordHead  = "pair-heard-v1 "
)

var pairRecordRe = regexp.MustCompile(`^` + pairRecordHead + `[0-9a-f]{64} [0-9a-f]{64}\n$`)

// PairMemory is what a node uses to remember that its pair has formed.
type PairMemory interface {
	Formed() bool
	Why() string // why it is not formed, for the alarm; empty when it is
	Keep() error
}

// PairRecord is the file.
type PairRecord struct {
	path, line string // the file, and what is in it for this pair
	formed     bool
	why        string
}

// OpenPairRecord reads the record at path for this pair. It never fails: a record that is missing, damaged or of another pair is "not formed", with the reason.
func OpenPairRecord(path string, key []byte, rt Runtime) *PairRecord {
	machine := ""
	if f := rt.Fence; f != nil {
		machine = strings.ToLower(f.SystemGUID + f.SystemUUID) // one of the two is set, by the method
	}
	code := func(what, of string) string {
		m := hmac.New(sha256.New, key)
		_, _ = fmt.Fprintf(m, "%s|%s|%d|%s", pairRecordLabel, what, rt.NodeID, of)
		return hex.EncodeToString(m.Sum(nil))
	}
	pair := pairRecordHead + code("pair", "") + " "
	r := &PairRecord{path: path, line: pair + code("machine", machine) + "\n"}
	got, err := readPairRecord(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.why = "there is no record that the two nodes ever heard each other"
	case err != nil:
		r.why = "the record that the two nodes heard each other cannot be used (" + oneLine(err.Error()) + ")"
	case !pairRecordRe.MatchString(got) || !hmac.Equal([]byte(got[:len(pair)]), []byte(pair)):
		r.why = "the record that two nodes heard each other is damaged or of another pair (another key)"
	case rt.Fence != nil && !hmac.Equal([]byte(got), []byte(r.line)):
		r.why = "the two nodes heard each other, but not since there is another machine behind the fence (or a fence at all)"
	default:
		r.formed = true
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
	b, err := io.ReadAll(io.LimitReader(f, 256))
	return string(b), err
}

// Formed says whether the two nodes of this pair have heard each other.
func (r *PairRecord) Formed() bool { return r.formed }

// Why says why the pair is not formed.
func (r *PairRecord) Why() string { return r.why }

// Keep writes the record, durably: it is asked when the two nodes hear each other.
func (r *PairRecord) Keep() error {
	d, err := openDir(filepath.Dir(r.path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := replaceFile(d, filepath.Base(r.path), r.line); err != nil {
		return err
	}
	r.formed, r.why = true, ""
	return nil
}
