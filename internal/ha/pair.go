// SPDX-License-Identifier: AGPL-3.0-only

package ha

import "time"

// What the node publishes of the pair besides its alarms (the status file's "pair"): the peer as this node hears it, the switchover, the last change of role. A
// value the node does not know is "unknown" or left out, never made up; the management service shows it as it is.

// PathReporter is what the tracker gives for the status of the pair: the liveness of the two paths (not used for a decision).
type PathReporter interface {
	Paths(now time.Time) [2]PathView
}

// PairStatus is the pair as this node sees it.
type PairStatus struct {
	// Quiesced is whether this node is quiesced (it refuses new calls).
	Quiesced   bool       `json:"quiesced"`
	Peer       PairPeer   `json:"peer"`
	Switchover PairSwitch `json:"switchover"`
	// Media is whether the standby has the media of every call that is up (absent while the role is not settled).
	Media      *PairMedia  `json:"media,omitempty"`
	LastChange *PairChange `json:"last_change,omitempty"`
	// Takeover is there while this node waits for a person to take over by hand, while that is done, and for a while after it was not (takeover.go).
	Takeover *PairTakeover `json:"takeover,omitempty"`
}

// PairPeer is what this node hears of its peer. Role is active, standby or unknown (a peer that is only taking over, or is not heard, is unknown), Quiesced yes, no
// or unknown (the peer is not heard, or is of a version that does not say).
type PairPeer struct {
	Role     string     `json:"role"`
	Quiesced string     `json:"quiesced"`
	Paths    []PairPath `json:"paths"`
}

// PairPath is one heartbeat path: "link" (the HA link) or "second" (the management network).
type PairPath struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
	// HeardAgoMS is how long ago a heartbeat last arrived on it, in milliseconds; absent when none has since the peer's process began.
	HeardAgoMS *int64 `json:"last_heard_ms,omitempty"`
	// Unproven: the two nodes have not heard each other yet on the addresses that this path has now. As long as that is so for a path, this node does not power a silent
	// peer off and does not take over by itself (heard.go).
	Unproven bool `json:"unproven,omitempty"`
}

// PairSwitch is the operator's request for a switchover: idle, in_progress (asked, the standby has not taken over yet) or failed (the request ended with no
// hand-over; it is said for a while). Since is when the request was made, or ended unanswered.
type PairSwitch struct {
	State string     `json:"state"`
	Since *time.Time `json:"since,omitempty"`
}

// PairTakeover is the taking over by hand: offered (the peer is silent and this node may not take the role by itself), in_progress (a person said that the peer is
// powered off; this node listens and then acts) or failed (it ended without the role; Reason says why, for ten minutes). Since is absent when it is only offered.
type PairTakeover struct {
	State  string     `json:"state"`
	Since  *time.Time `json:"since,omitempty"`
	Reason string     `json:"reason,omitempty"`
}

// PairChange is the last change of role this node made (a process that has not changed role has none).
type PairChange struct {
	Time   time.Time `json:"time"`
	Reason string    `json:"reason"`
}

func (n *Node) noteChange(at time.Time, why string) {
	n.mu.Lock()
	n.changeAt, n.changeWhy = at, why
	n.mu.Unlock()
}

// expireSwitchover ends a request that stood for its whole wait without a hand-over: it is a switchover that failed, and is told as such for a while.
func (n *Node) expireSwitchover(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.switchUntil.IsZero() && now.After(n.switchUntil) {
		if n.setAsk == "" { // one for settings is asked again: it is not an operator's switchover that failed
			n.switchFailed = n.switchUntil
		}
		n.switchUntil, n.setAsk = time.Time{}, ""
	}
}

// Pair is the status of the pair as this node sees it now. Any goroutine may call it.
func (n *Node) Pair() PairStatus {
	now := n.Now()
	var p Peer
	if n.Peers != nil {
		p = n.Peers.Peer(now)
	}
	seen := p.OnLink || p.OnSecond
	ps := PairStatus{Peer: PairPeer{Role: "unknown", Quiesced: "unknown", Paths: []PairPath{}}}
	if seen {
		switch p.Role {
		case Active:
			ps.Peer.Role = "active"
		case Standby:
			ps.Peer.Role = "standby"
		}
		if p.QuiescedKnown {
			ps.Peer.Quiesced = "no"
			if p.Quiesced {
				ps.Peer.Quiesced = "yes"
			}
		}
	}
	n.mu.Lock()
	unproven := n.unproven
	n.mu.Unlock()
	if pr, ok := n.Peers.(PathReporter); ok {
		v := pr.Paths(now)
		for i, name := range []string{"link", "second"} {
			pp := PairPath{Name: name, Up: v[i].Up, Unproven: unproven[i]}
			if v[i].Heard {
				ms := v[i].Ago.Milliseconds()
				pp.HeardAgoMS = &ms
			}
			ps.Peer.Paths = append(ps.Peer.Paths, pp)
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	ps.Quiesced = n.pub.Quiesced
	if n.pub.Role == Active || n.pub.Role == Standby {
		m, _ := n.media(n.pub.Role)
		if !seen {
			m = PairMedia{State: MediaNotCompared} // a standby that is not there has nothing, whatever it said last
		}
		ps.Media = &m
	}
	ps.Switchover = PairSwitch{State: "idle"}
	switch {
	case !n.switchUntil.IsZero() && !now.After(n.switchUntil):
		since := n.switchSince
		ps.Switchover = PairSwitch{State: "in_progress", Since: &since}
	case !n.switchFailed.IsZero() && now.Sub(n.switchFailed) < noticeFor:
		since := n.switchFailed
		ps.Switchover = PairSwitch{State: "failed", Since: &since}
	}
	switch {
	case !n.tkAt.IsZero():
		since := n.tkAt
		ps.Takeover = &PairTakeover{State: "in_progress", Since: &since}
	case !n.tkFailed.IsZero() && now.Sub(n.tkFailed) < noticeFor:
		since := n.tkFailed
		ps.Takeover = &PairTakeover{State: "failed", Since: &since, Reason: n.tkWhy}
	case n.tkOffer:
		ps.Takeover = &PairTakeover{State: "offered"}
	}
	if !n.changeAt.IsZero() {
		ps.LastChange = &PairChange{Time: n.changeAt, Reason: n.changeWhy}
	}
	return ps
}

// utcPair is the pair with its times in UTC, as the file carries them.
func utcPair(p *PairStatus) *PairStatus {
	if p == nil {
		return nil
	}
	c := *p
	if p.Switchover.Since != nil {
		t := p.Switchover.Since.UTC()
		c.Switchover.Since = &t
	}
	if p.Takeover != nil && p.Takeover.Since != nil {
		tk := *p.Takeover
		t := tk.Since.UTC()
		tk.Since = &t
		c.Takeover = &tk
	}
	if p.LastChange != nil {
		lc := *p.LastChange
		lc.Time = lc.Time.UTC()
		c.LastChange = &lc
	}
	return &c
}
