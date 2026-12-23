// SPDX-License-Identifier: AGPL-3.0-only

// Package freeze says whether the configuration may be changed while a node, or a pair of nodes, is upgraded (docs/UPGRADE.md). Owner decision, 2026-12-22: it is
// frozen from the start of the upgrade of the first node until both run the same release, and an administrator can lift that for a while.
package freeze

import (
	"os"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
)

const (
	// File is there while osbc-upgrade changes this node, and after an upgrade that did not end. Root makes it; everyone may look.
	// (Not in /run/osbc-upgrade: that folder is of osbc-upgrade-web.service, private and gone when it stops.)
	File = "/run/osbc-upgrading"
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

	mu            sync.Mutex
	peer          string
	peerUpgrading bool
	liftedUntil   time.Time
	liftedBy      string
}

// New makes the gate of a node that runs the release own.
func New(own string, upgrading func() bool, now func() time.Time) *Gate {
	return &Gate{own: own, upgrading: upgrading, now: now}
}

// FileThere says whether the file of an upgrade is there. A file that cannot be looked at for another reason than that it is not there counts as there.
func FileThere(path string) bool {
	_, err := os.Lstat(path)
	return err == nil || !os.IsNotExist(err)
}

// Own is the release of this node and whether it is being upgraded, for the other node.
func (g *Gate) Own() (release string, upgrading bool) { return g.own, g.upgrading() }

// Heard notes what the other node said of itself. What is not a release (a node of before this, a development build) changes nothing known of its release: a node
// that is not reached any more has not changed its release either.
func (g *Gate) Heard(release string, upgrading bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.peerUpgrading = upgrading
	if buildinfo.IsRelease(release) {
		g.peer = release
	}
}

// State says whether changes are refused now, and why. paired: the running configuration has a pair (the configuration store asks with its lock held, so the gate
// must not ask it back).
func (g *Gate) State(paired bool) State {
	upgrading := g.upgrading()
	g.mu.Lock()
	defer g.mu.Unlock()
	st := State{Release: g.own}
	if paired {
		st.Peer = g.peer
	}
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
