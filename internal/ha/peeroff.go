// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"crypto/hmac"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A node that runs alone, with its peer confirmed off, and whose service crashes (docs/HA-REPLICATION.md, "A crash while the other node is off"): the new process
// hears nobody, and when the controller of the peer does not answer it would wait for a person, with nobody active. So the confirmation is kept over a crash (owner,
// 2026-12-23): the controller is asked first, and when it gives no answer what was confirmed counts, as the statement of a person does.
//
// The confirmation is about this loss of the peer only. It ends when the peer gives any sign of life, when its controller says "on", when this node is quiesced as a
// standby, when the service is asked to end, and when the machine starts. The node writes the time again and again while it listens and hears nobody: a note that is
// older than activeNoteFor is of a service that was away, and nobody knows what the peer did meanwhile.

const (
	offHead       = "peer-off-v1"
	offHand       = "hand"       // a person said so
	offController = "controller" // the controller of the peer did
)

// OffMemory is what a node uses to remember over a crash that its peer was confirmed off.
type OffMemory interface {
	Kept() (how string)    // what the service before this one knew, when that counts for this one (empty: nothing)
	Keep(how string) error // it is so now
	Clear() error          // it is not so any more
	End() error            // the service was asked to end: nothing is kept, and nothing is written after this
}

// OffNote is the file, in /run. A code made with the key of the pair is over all of it, over the id of this node and over the addresses of both paths; the machine
// that the fence powers off has a code of its own, because a fence that is taken out does not make another peer (heard.go).
type OffNote struct {
	path, boot    string
	up            func() (time.Duration, error) // how long the machine runs: a clock that nobody sets
	machine, ends string
	code          func(what, of string) string
	how, why      string
	replace       func(d *os.Root, name, content string) error

	mu    sync.Mutex // End comes from another goroutine than the steps
	ended bool
}

// OpenOffNote reads the note. It counts only when the service before this one is known to have crashed (crashed): what does not count is taken away.
func OpenOffNote(path, boot string, key []byte, rt Runtime, crashed bool, up func() (time.Duration, error)) *OffNote {
	o := &OffNote{path: path, boot: boot, up: up, replace: replaceFile, ends: pathEnds(rt.Link) + " " + pathEnds(rt.Second),
		code: func(what, of string) string { return pairCode(key, rt.NodeID, what, of) }}
	o.machine = o.code("off-machine", rt.fencedMachine())
	s, err := readPairRecord(path)
	f := strings.Fields(s)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return o
	case err != nil:
		o.why = "it cannot be read: " + oneLine(err.Error())
	case !crashed:
		o.why = "the service before this one is not known to have crashed"
	case len(f) != 6 || f[0] != offHead || s != strings.Join(f, " ")+"\n" || f[3] != offHand && f[3] != offController:
		o.why = "it is damaged"
	case boot == "" || f[1] != boot:
		o.why = "it is of another start of the machine"
	case !hmac.Equal([]byte(f[5]), []byte(o.seal(f[1], f[2], f[3], f[4]))):
		o.why = "it is damaged, or of another key, node id or address of the pair"
	case rt.Fence != nil && !hmac.Equal([]byte(f[4]), []byte(o.machine)):
		o.why = "there is another machine behind the fence"
	default:
		at, err := strconv.ParseInt(f[2], 10, 64)
		now, uerr := up()
		if uerr != nil {
			o.why = "it is not known how long this node did not listen: " + oneLine(uerr.Error())
			break
		}
		if sec := int64(now / time.Second); err != nil || at > sec || sec-at > int64(activeNoteFor/time.Second) {
			o.why = "its time is in the future, or this node did not listen for too long since"
			break
		}
		o.how = f[3]
		return o
	}
	if err := o.Clear(); err != nil {
		o.why += " (and it cannot be taken away: " + oneLine(err.Error()) + ")"
	}
	return o
}

func (o *OffNote) seal(boot, at, how, machine string) string {
	return o.code("off", strings.Join([]string{boot, at, how, machine, o.ends}, " "))
}

// Kept is what the service before this one knew.
func (o *OffNote) Kept() string { return o.how }

// Why says why a note that was there does not count (empty: it does, or there was none).
func (o *OffNote) Why() string { return o.why }

// Keep writes that the peer is confirmed off and not heard since.
func (o *OffNote) Keep(how string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.boot == "" || o.ended {
		return nil
	}
	now, err := o.up()
	if err != nil {
		return err
	}
	d, err := openDir(filepath.Dir(o.path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	at := strconv.FormatInt(int64(now/time.Second), 10)
	return o.replace(d, filepath.Base(o.path), strings.Join([]string{offHead, o.boot, at, how, o.machine, o.seal(o.boot, at, how, o.machine)}, " ")+"\n")
}

// uptimeFile says how long the machine runs, the time in which it was suspended too (CLOCK_BOOTTIME). A time server or a person who sets the clock does not change it, so
// a service that was away for an hour cannot look as if it was away for seconds.
const uptimeFile = "/proc/uptime"

func uptimeOf(path string) (time.Duration, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the path is a constant
	if err != nil {
		return 0, err
	}
	first, _, _ := strings.Cut(string(b), " ")
	s, err := strconv.ParseFloat(first, 64)
	if err != nil || !(s >= 0 && s < 1e9) { // not a number is neither
		return 0, fmt.Errorf("ha: %s does not say how long the machine runs", path)
	}
	return time.Duration(s * float64(time.Second)), nil
}

// Clear takes the note away.
func (o *OffNote) Clear() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return removeNote(o.path)
}

// End takes the note away for good.
func (o *OffNote) End() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ended = true
	return removeNote(o.path)
}

// peerOff is what a node knows of a peer that was confirmed off and that gave no sign of life since.
type peerOff struct {
	how   string    // offHand or offController (empty: it is not confirmed)
	since time.Time // when this process learned it
	kept  bool      // the process before this one did, and this one has not taken the role on it yet
	next  time.Time // when the note is written again
	stale bool      // the note is to be taken away, and that did not work yet
	said  bool      // that the note cannot be written, or taken away, is in the log
}

// confirmOff is called when the peer is known to be off.
func (n *Node) confirmOff(how string, now time.Time) { n.off = peerOff{how: how, since: now} }

// restoreOff takes what the service before this one knew.
func (n *Node) restoreOff() {
	if n.Off == nil {
		return
	}
	how := n.Off.Kept()
	if how == "" {
		return
	}
	n.off = peerOff{how: how, since: n.start, kept: true}
	n.offAt = n.start // the controller is asked and gets no order (Input.WasOff)
	n.logf("osbc-ha: before the last crash of this service %s, and node %d was not heard since: if that is still so, this node takes the role", n.offText(), n.PeerID)
}

func (n *Node) offText() string {
	if n.off.how == offHand {
		return fmt.Sprintf("a person said that node %d is powered off", n.PeerID)
	}
	return fmt.Sprintf("the controller of node %d confirmed that it is powered off", n.PeerID)
}

// checkOff ends the confirmation when it no longer holds. It is part of every look at the peer.
func (n *Node) checkOff(now time.Time, seen bool) {
	if n.off.how == "" {
		return
	}
	sign := n.lastSign()
	switch {
	case !sign.IsZero() && (n.off.kept || sign.After(n.off.since)), // nothing that this process heard is from before the confirmation that it was given
		seen && (n.off.kept || now.Sub(n.off.since) > n.Dead): // a path counts as alive for the dead time after the last heartbeat
		n.forgetOff(fmt.Sprintf("node %d is heard", n.PeerID))
	case n.q && n.role != Active: // as for a statement (takeover.go)
		n.forgetOff("this node is quiesced")
	}
}

// forgetOff ends the confirmation and takes the note away at once.
func (n *Node) forgetOff(why string) {
	if n.off.how == "" {
		return
	}
	n.logf("osbc-ha: that node %d was confirmed powered off does not count any more: %s", n.PeerID, why)
	if n.off.kept {
		n.offAt = time.Time{}
	}
	n.off = peerOff{stale: true}
	n.noteOff(n.Now())
}

// keptOff says whether the role may be taken on what the service before this one knew: this node has listened for the dead time, with its gateway there.
func (n *Node) keptOff(now time.Time) bool {
	at := n.start
	if n.gwBackAt.After(at) {
		at = n.gwBackAt
	}
	return n.off.kept && now.Sub(at) >= n.Dead
}

// noteOff keeps the note as this node knows it.
func (n *Node) noteOff(now time.Time) {
	var err error
	switch {
	case n.Off == nil:
		return
	case n.off.stale:
		if err = n.Off.Clear(); err == nil {
			n.off.stale = false
		}
	case n.off.how == "" || now.Before(n.off.next):
		return
	default:
		n.off.next = now.Add(activeNoteEvery)
		err = n.Off.Keep(n.off.how)
	}
	if err != nil && !n.off.said {
		n.logf("osbc-ha: the note that node %d is confirmed powered off could not be written or taken away: %s", n.PeerID, oneLine(err.Error()))
	}
	n.off.said = err != nil
}
