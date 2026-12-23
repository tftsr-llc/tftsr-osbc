// SPDX-License-Identifier: AGPL-3.0-only

// Package freeze says whether the configuration may be changed while a node, or a pair of nodes, is upgraded (docs/UPGRADE.md). Owner decision, 2026-12-22: it is
// frozen from the start of the upgrade of the first node until both run the same release, and an administrator can lift that for a while.
package freeze

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
)

const (
	// File is there while osbc-upgrade changes this node, and after an upgrade that did not end. Root makes it; everyone may look. It outlives a power loss, so that
	// the node is frozen from the boot on until the recovery has done its work.
	File = "/var/lib/osbc-upgrading"
	// Lift is how long an administrator lifts the freeze for: a change is several requests, and one that goes wrong must be put right.
	Lift = time.Hour
)

// The reasons of a freeze.
const (
	ThisNode = "this_node" // this node is being upgraded, or its upgrade did not end
	PeerNode = "peer"      // the other node is
	Releases = "releases"  // the two nodes run different releases
)

// State is what there is to say of the freeze.
type State struct {
	Frozen  bool   `json:"frozen"` // changes are refused now
	Reason  string `json:"reason,omitempty"`
	Release string `json:"release"`
	Peer    string `json:"peer_release,omitempty"`
	// LiftedUntil and LiftedBy are set while an administrator has lifted the freeze.
	LiftedUntil *time.Time `json:"lifted_until,omitempty"`
	LiftedBy    string     `json:"lifted_by,omitempty"`
}

// Gate knows what this node knows of the two upgrades. Its methods may be called at the same time.
type Gate struct {
	own       string
	upgrading func() bool // this node is being upgraded
	now       func() time.Time
	file      string // what was heard, for the next start

	mu            sync.Mutex
	peer          string
	peerUpgrading bool
	liftedUntil   time.Time
	liftedBy      string
}

// heard is what is kept of the other node.
type heard struct {
	Release   string `json:"release"`
	Upgrading bool   `json:"upgrading"`
}

// New makes the gate of a node that runs the release own. What it hears of the other node is kept in file: a service that starts again while the other node is
// away, or is upgraded itself, still knows it. With an empty name, or a file that cannot be used, it is known until the service ends.
func New(own string, upgrading func() bool, now func() time.Time, file string) *Gate {
	g := &Gate{own: own, upgrading: upgrading, now: now, file: file}
	var h heard
	if b, err := os.ReadFile(file); err == nil && len(b) < 1024 && json.Unmarshal(b, &h) == nil { //nolint:gosec // a file of the service's own state folder
		g.peerUpgrading = h.Upgrading
		if buildinfo.IsRelease(h.Release) {
			g.peer = h.Release
		}
	}
	return g
}

// keep writes what was heard. It is best effort: the gate goes on with what it has in memory. The caller holds g.mu.
func (g *Gate) keep() {
	if g.file == "" {
		return
	}
	b, err := json.Marshal(heard{g.peer, g.peerUpgrading})
	if err != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(g.file), ".peer-*")
	if err != nil {
		return
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err != nil || cerr != nil || os.Rename(f.Name(), g.file) != nil {
		_ = os.Remove(f.Name())
	}
}

// FileThere says whether the file of an upgrade is there. A file that cannot be looked at for another reason than that it is not there counts as there.
func FileThere(path string) bool {
	_, err := os.Lstat(path)
	return err == nil || !os.IsNotExist(err)
}

// Own is the release of this node and whether it is being upgraded, for the other node.
func (g *Gate) Own() (release string, upgrading bool) { return g.own, g.upgrading() }

// Heard notes what the other node said of itself. No release at all is a node of before this, and changes nothing known; a development build has none, and what was
// known of the node before is wrong then. A node that is not reached any more has not changed its release.
func (g *Gate) Heard(release string, upgrading bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	was := heard{g.peer, g.peerUpgrading}
	g.peerUpgrading = upgrading
	switch {
	case buildinfo.IsRelease(release):
		g.peer = release
	case release != "":
		g.peer = ""
	}
	if was != (heard{g.peer, g.peerUpgrading}) {
		g.keep()
	}
}

// State says whether changes are refused now, and why. paired: the running configuration has a pair (the configuration store asks with its lock held, so the gate
// must not ask it back).
func (g *Gate) State(paired bool) State {
	upgrading := g.upgrading()
	g.mu.Lock()
	defer g.mu.Unlock()
	if !paired && (g.peer != "" || g.peerUpgrading) { // the pair was taken apart: a node that comes later is another one
		g.peer, g.peerUpgrading = "", false
		g.keep()
	}
	st := State{Release: g.own, Peer: g.peer}
	switch {
	case upgrading:
		st.Reason = ThisNode
	case paired && g.peerUpgrading:
		st.Reason = PeerNode
	case paired && buildinfo.IsRelease(g.own) && g.peer != "" && g.peer != g.own:
		st.Reason = Releases
	default:
		return st
	}
	if g.now().Before(g.liftedUntil) {
		until := g.liftedUntil
		st.LiftedUntil, st.LiftedBy = &until, g.liftedBy
		return st
	}
	st.Frozen = true
	return st
}

// LiftFor lifts the freeze for the time of Lift from now. It is kept in memory only: a node that starts again is frozen again.
func (g *Gate) LiftFor(actor string) time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.liftedUntil, g.liftedBy = g.now().Add(Lift), actor
	return g.liftedUntil
}
