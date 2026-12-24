// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The first fence after a start (docs/HA-REPLICATION.md, "Two nodes that start at the same time"): when the power of a site comes back and the two nodes do not hear
// each other, both would power the other off, and a power off that takes some seconds leaves none. So the higher id leaves the lower one the time of a whole
// fence first (owner, 2026-12-23): by then it is off, or the lower id could not do it. A peer that was heard since the start is not in question.

// Only the time in which the gateway answers counts for the wait: without it neither node does anything, and after a power failure the switch of the site may take
// longer than the nodes, or answer for a moment and start again. The time is added up, so that a gateway that comes and goes does not put the takeover off for ever.

// startWait is how long that is. Both settle for one dead time, and one more is for the moments between the two starts.
func (n *Node) startWait() time.Duration {
	wait := 2 * n.Dead
	// a peer that never was heard is not powered off by itself; and a node that carried the calls a moment ago did not start with the site: only its service did
	if n.Fence != nil && n.formed && !n.wasActive {
		wait += n.fenceTakes
	}
	return wait
}

// waitsForLower says whether this node, with a peer that is silent, still leaves the lower id its time.
func (n *Node) waitsForLower(now time.Time) bool {
	return n.role == Standby && !n.peerHeard && !n.off.kept && n.ID > n.PeerID && !n.graceOver(now)
}

// countGateway takes the answer (gw) of the gateway at now. An answer counts until the next question, so that a gateway that answers every other one gets there too;
// when the next one has no answer, for no longer than the dead time, as it is not known when it went.
func (n *Node) countGateway(now time.Time, gw bool) {
	if n.gw && !n.gwAt.IsZero() {
		d := max(now.Sub(n.gwAt), 0)
		if !gw {
			d = min(d, n.Dead)
		}
		n.gwUp += d
	}
	n.gwAt = now
}

// graceOver says whether the wait is over.
func (n *Node) graceOver(now time.Time) bool {
	up := n.gwUp
	if n.gw && !n.gwAt.IsZero() {
		up += max(now.Sub(n.gwAt), 0)
	}
	return !n.gwAt.IsZero() && up >= n.startWait()
}

// waitText is for the log and the alarm (empty: it is the short wait, or none).
func (n *Node) waitText(now time.Time) string {
	if !n.waitsForLower(now) || n.startWait() <= 2*n.Dead {
		return ""
	}
	return fmt.Sprintf("node %d waits until its gateway has answered for %s before it powers node %d off, so that two nodes that start together do not power each other off", n.ID, n.startWait().Round(time.Second), n.PeerID)
}

// activeNoteFor is how old the note may be: time enough for the service to be stopped and started by an upgrade. activeNoteEvery is how often it is written.
const (
	activeNoteFor   = time.Minute
	activeNoteEvery = 2 * time.Second
	activeNoteHead  = "active-v1"
	bootIDFile      = "/proc/sys/kernel/random/boot_id"
)

// ActiveMemory is what a node uses to know, when its service starts, that it was the active node a moment ago.
type ActiveMemory interface {
	WasActive() bool
	Keep(now time.Time) error
	Clear() error
}

// ActiveNote is the file: the active node writes the time into it, with the id of this start of the machine. It is a hint that saves a wait and nothing else.
type ActiveNote struct {
	path, boot string
	was        bool
}

// OpenActiveNote reads the note. What is missing, damaged, old or of another start of the machine is "it was not active".
func OpenActiveNote(path, boot string, now time.Time) *ActiveNote {
	a := &ActiveNote{path: path, boot: boot}
	s, err := readPairRecord(path)
	f := strings.Fields(s)
	if err != nil || boot == "" || len(f) != 3 || f[0] != activeNoteHead || f[1] != boot {
		return a
	}
	sec, err := strconv.ParseInt(f[2], 10, 64)
	age := now.Sub(time.Unix(sec, 0))
	a.was = err == nil && age >= 0 && age <= activeNoteFor
	return a
}

// WasActive says whether this node was active a moment before its service started.
func (a *ActiveNote) WasActive() bool { return a.was }

// Keep writes that this node is active now.
func (a *ActiveNote) Keep(now time.Time) error {
	if a.boot == "" {
		return nil
	}
	d, err := openDir(filepath.Dir(a.path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return replaceFile(d, filepath.Base(a.path), fmt.Sprintf("%s %s %d\n", activeNoteHead, a.boot, now.Unix()))
}

// Clear takes the note away.
func (a *ActiveNote) Clear() error { return removeNote(a.path) }

func removeNote(path string) error {
	d, err := openDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Remove(filepath.Base(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// bootID is the id the kernel made when the machine started (empty: not known, and then no note counts).
func bootID() string {
	b, err := os.ReadFile(bootIDFile)
	if s := strings.TrimSpace(string(b)); err == nil && len(strings.Fields(s)) == 1 {
		return s
	}
	return ""
}

// noteActive keeps the note while this node is active. A failure costs a longer wait after a restart, no more: one line in the log.
func (n *Node) noteActive(now time.Time) {
	if n.Recent == nil || n.role != Active || now.Before(n.noteAt) {
		return
	}
	n.noteAt = now.Add(activeNoteEvery)
	err := n.Recent.Keep(now)
	if err != nil && !n.noteBad {
		n.logf("osbc-ha: it could not be noted that this node is active: %s", oneLine(err.Error()))
	}
	n.noteBad = err != nil
}

// gaveUp takes the note away when another node has the role now, or is about to take it. A note that stays is too old after a minute.
func (n *Node) gaveUp() {
	if n.Recent == nil {
		return
	}
	n.noteAt = time.Time{}
	if err := n.Recent.Clear(); err != nil {
		n.logf("osbc-ha: the note that this node was active could not be taken away: %s", oneLine(err.Error()))
	}
}
