// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// Peers is what the node knows of its peer (the heartbeat tracker): what it says and whether it is heard, and a way to tell the tracker that the gateway was lost.
type Peers interface {
	Peer(now time.Time) Peer
	GatewayChanged()
}

// Addresses is the holder of the virtual addresses.
type Addresses interface {
	Take(ctx context.Context) error
	Release(ctx context.Context) error
	Present(ctx context.Context) (have, total int, err error)
}

// Alarms is the alarm engine: the alarms of the ha ids that are true now.
type Alarms interface {
	Sync(managed []string, conds []alarm.Condition) error
}

var haAlarmIDs = []string{"ha.peer.lost", "ha.path.lost", "ha.gateway.lost", "ha.failover", "ha.split.brain", "ha.fence.hold", "ha.fence.failed", "ha.release.failed", "ha.sessions.unwritable", "ha.media.owner", "ha.sessions.missing", "ha.sessions.missing.emergency", "ha.sessions.unproven", "ha.standby.quiesced", "ha.active.quiesced", "ha.settings.pending", "ha.pair.unformed", "ha.heartbeat.refused", "ha.service.crashed"}

const (
	noticeFor      = 10 * time.Minute // how long a failover or a split brain stays an alarm after it happened (in memory: a restart forgets it)
	checkHeldEvery = 10 * time.Second // how often the addresses are compared with the role
)

// Node runs the decisions of one node of the pair. Start and Step are called by one goroutine (every second or so); State is safe to call from any other (the
// heartbeat senders read it). Now must be the process clock with its monotonic reading (time.Now, not rounded or converted): a wall clock that jumps would make a
// fresh process settled at once, or never. Fence runs inside Step and may take a while (it is bounded): the heartbeats go on meanwhile, because they do not wait for Step.
type Node struct {
	sessMu      sync.Mutex // the probe of the peer's session database runs on its own loop
	sessBad     bool
	sessWhy     string
	sessAt      time.Time // when the probe found it
	missing     [2]int    // the calls that are up and have no session here, and how many of them may be emergency calls
	kept        int       // sessions that stay here because nothing proves their calls ended
	compared    bool      // the two nodes' sessions were compared lately (on the standby)
	peerMedia   PairMedia // what the standby reported of its sessions (on the active node)
	peerReports bool      // it has reported since this node is active
	mediaWhy    string    // why the media relay does not follow the role (empty: it does)
	heardSince  time.Time // since when the peer has been heard without a gap in the steps (zero: it is not)
	ID, PeerID  int
	Peers       Peers
	VIP         Addresses
	Alarms      Alarms
	Fence       func(ctx context.Context) error // nil: no way to fence is configured
	// Quiesced says whether an operator has quiesced this node (nil: never). A quiesced standby does not take over.
	Quiesced func() bool
	// CallsUp is how many calls are up on this node (nil, or false: not known). With none, new settings are not held back for the audio of any.
	CallsUp func() (int, bool)
	// Leftovers asks the media relay of this node about sessions without a call record that carry audio (relay.CountLeftovers); nil: there are none.
	Leftovers func(context.Context) relay.Leftovers
	// Memory remembers across restarts that the two nodes of this pair have heard each other: before that no peer is powered off (nil: it is known only while this
	// process has heard the peer).
	Memory PairMemory
	// Recent says whether this node was active a moment before its service started (nil: it was not; firstfence.go).
	Recent ActiveMemory
	// Crashes says how the service before this one ended (nil: in order; crash.go).
	Crashes CrashMemory
	// Off remembers over a crash that the peer was confirmed off (nil: it does not; peeroff.go).
	Off         OffMemory
	Policy      FencePolicy
	Gateway     func(ctx context.Context) bool
	Now         func() time.Time
	Dead        time.Duration                              // the dead time of the paths: a process that has listened that long is settled
	HoldDownFor time.Duration                              // after a change of role, no hand-over and no take-over by the lower-id rule for this long
	Listen      func(ctx context.Context, d time.Duration) // optional: waits while the heartbeats come in (a timer)
	Logf        func(format string, args ...any)           // optional: the cause of a fence that failed is logged here (one line, and another when a later try fails for another cause)

	// only the goroutine of Step uses these
	started      bool
	start        time.Time
	role         Role
	term         uint64
	maxTerm      uint64
	handedOver   bool
	yields       bool // after a crash node 1 says that node 2 may have the role (crash.go)
	waits        bool // and gives it the time to take it
	off          peerOff
	leadsBad     bool // crash.go
	peerLed      bool // this process has heard the peer as the active node
	peerHeard    bool
	formed       bool          // the two nodes have heard each other on both paths as they are now, in this process or an earlier one (Memory)
	heardOn      [2]bool       // on which paths, in this process
	leaving      bool          // the service ends, and starts again on other addresses (set by Service, before Stop)
	moved        bool          // it started on addresses that are not proven, and says so until the peer has heard it: a crash leaves no time for a goodbye
	byes         uint64        // how often the peer had said that it goes to other addresses, when that was last looked at
	offAt        time.Time     // when the controller last confirmed the power off of the peer (zero: the peer was heard since, or its controller says "on")
	peerMoves    bool          // it says so now
	wasActive    bool          // Recent, as it was at the start
	fenceTakes   time.Duration // the most the fence of the other node takes (fenceTotalTime)
	noteAt       time.Time     // the note that this node is active is written again after this ...
	noteBad      bool          // ... and could not be written the last time
	keepErr      string
	keepAt       time.Time // that could not be written down: it is tried again after this
	silent       bool
	episode      uint64
	episodes     uint64
	fence        FenceState
	fenceFor     uint64
	fenceFails   int       // the fences that failed for this loss of the peer, with none that worked since
	fenceAgain   time.Time // a fence that failed is tried again after this ("hold" only)
	fenceHeard   bool      // the last fence was ended because the peer was heard: the next one listens first
	fenceCause   string    // the last cause logged: the same one is not logged at every try
	gw           bool
	gwUp         time.Duration // how long the gateway answered since the start (firstfence.go)
	gwAt         time.Time     // when the gateway was last asked
	gwLostAt     time.Time     // when the gateway was last lost
	silentAt     time.Time     // when the peer last went silent
	holdUntil    time.Time     // a standby whose gateway came back waits to hear the peer until then
	gwBackAt     time.Time     // when the gateway last came back
	holdFor      time.Time     // the silence (silentAt) the wait was made for: one wait for each silence
	lastChange   time.Time
	pendRelease  bool // a release that failed and is retried while the node is not active
	announcePend bool // the addresses are held but an announcement failed: it is retried
	lastHeld     time.Time
	handoverTerm uint64
	seenSince    time.Time // since when the peer has been seen without a gap
	nextHandover time.Time // a hand-over that failed is not tried again before this
	handoverFail bool      // the last hand-over failed to release the addresses
	changedAt    time.Time // when the node last changed role (under mu; RequestSwitchover reads it)
	q            bool      // whether the node is quiesced, read once at the start of a step (only the goroutine of Step uses it)
	peerAskAt    time.Time // when the peer last asked for a switchover (under mu): the requests of the peer are rate limited
	switchUntil  time.Time // a switchover was asked for and stands until then (set by RequestSwitchover, under mu)
	failoverAt   time.Time
	failoverText string
	splitAt      time.Time

	// what the status of the pair says (under mu: the status file is written by the goroutine of Step and by the one that retires the service)
	switchSince  time.Time // when the request for a switchover standing now was made
	switchFailed time.Time // when the last request ended with no hand-over (zero: none, or it is long ago)
	changeAt     time.Time // the last change of role this node made, and why
	changeWhy    string

	fenceOn    bool // the last try failed because the controller says that the peer is on
	fenceEarly bool // the last try was for a person, in the wait of the higher id after a start: when that is over it is tried again before anything follows from it

	// taking over by hand (takeover.go; under mu)
	tkAt     time.Time // when the statement that stands was made (zero: none)
	tkFailed time.Time // when the last one ended without the role ...
	tkWhy    string    // ... and why
	tkOffer  bool      // the node waits for a person
	unproven [2]bool   // the paths on whose addresses the peer has not been heard yet
	refused  refusals

	// the settings that wait for the service to start again (settings.go; under mu)
	setRunLink, setRunSecond RuntimePath // the heartbeat addresses the service uses
	setLoaded                string      // the ones the service runs on (empty: the file has not been read yet)
	setSum                   string      // the ones in the file, when they are others
	setSince                 time.Time   // since when they wait
	setBadSince              time.Time   // since when the file cannot be read
	setAsk                   string      // the settings the request for a switchover that stands was made for (empty: an operator's)
	setHeld                  bool        // the hand-over for them waits for a person, or for the standby to have the media of the calls
	setLink                  bool        // the ones in the file have other addresses of the HA link ...
	setSecond                bool        // ... or of the second path
	setShared                bool        // the ones in the file differ in what both nodes have, so the peer starts again for them too
	setEpoch                 uint64      // the process of the peer when they were first seen
	setPeerAt                time.Time   // when a hand-over was first refused because the peer is still that process
	setFailed                string      // the settings a hand-over was made for that did not move the role ...
	setFailure               error       // ... and what went wrong
	setWhy                   string      // why the last request for them was refused
	setHanded                string      // the settings the last hand-over was made for (only the goroutine of Step uses it)

	mu        sync.Mutex
	pub       State
	lastConds []alarm.Condition // the conditions of the last sync: Stop writes them again with the role it ends with
}

// Start releases the virtual addresses (a node that has just started holds none) and becomes a standby. A node that cannot release them did not start.
func (n *Node) Start(ctx context.Context) error {
	if n.started {
		return errors.New("ha: the node has started already: a node is started once, by a process of its own")
	}
	if n.Peers == nil || n.VIP == nil || n.Alarms == nil || n.Gateway == nil || n.Now == nil || n.ID == n.PeerID || n.Dead <= 0 {
		return errors.New("ha: the node is not set up")
	}
	if err := n.VIP.Release(ctx); err != nil {
		return fmt.Errorf("ha: the virtual addresses could not be released at start: %w", err)
	}
	n.start, n.role, n.gw, n.started = n.Now(), Standby, true, true
	n.lastHeld = n.start
	n.yields, n.waits = n.givesWay(n.start)
	n.formed = n.Memory != nil && n.Memory.Formed()
	n.moved = n.Memory != nil && n.Memory.Proved() != [2]bool{true, true}
	n.remember(n.start, Peer{}) // a record of other addresses is taken out at once: a service that ends before its first step ran on these all the same
	n.restoreOff()
	n.wasActive, n.fenceTakes = n.Recent != nil && n.Recent.WasActive(), fenceTotalTime
	if why := n.waitText(n.start); why != "" {
		n.logf("osbc-ha: unless node %d is heard, %s", n.PeerID, why)
	}
	n.publish(n.role, false)
	return nil
}

// State is what the node says of itself in its heartbeats.
func (n *Node) State() State {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.pub
}

func (n *Node) publish(role Role, ready bool) {
	n.mu.Lock()
	if role != n.pub.Role {
		n.changedAt = n.Now()
	}
	// a quiesced standby says it will not take the role (the peer then takes it: a restarted peer with the higher id would otherwise wait for it for ever)
	if role != Active {
		n.forgetPeerMedia()
	}
	n.pub = State{Role: role, Term: n.term, Gateway: n.gw, Ready: ready, HandedOver: n.handedOver || (role == Standby && (n.q || n.yields)), Quiesced: n.q,
		Moves: n.moved || n.leaving && role != Active} // one that ends and still has its virtual addresses does not say so: its peer has to power it off
	n.mu.Unlock()
}

func (n *Node) input(now time.Time, p Peer) Input {
	skipLink, skipSecond := n.switchSkips()
	return Input{Role: n.role, Term: n.term, Peer: p, Gateway: n.gw, Settled: now.Sub(n.start) >= n.Dead, PeerHeard: n.peerHeard, HandedOver: n.handedOver,
		HoldDown: n.waits || !n.lastChange.IsZero() && now.Sub(n.lastChange) < n.HoldDownFor, GatewayRecent: now.Before(n.holdUntil), Grace: n.graceOver(now), Fence: n.fence, FenceFor: n.fenceFor,
		Episode: n.episode, OnFenceFailure: n.Policy, ID: n.ID, PeerID: n.PeerID, Switchover: n.switchAsked(now), SkipLink: skipLink, SkipSecond: skipSecond, Quiesced: n.q,
		Formed: n.formed, WasOff: !n.offAt.IsZero(), Takeover: n.takeoverDue(now) || n.keptOff(now)}
}

// switchoverWait is how long a request for a switchover stands: a standby that does not become ready in that time leaves it unanswered, and a later moment must
// not carry out a request nobody remembers.
const switchoverWait = 30 * time.Second

// switchCooldown is how long after a change of role a node takes no request for a switchover: a request that is retried (an answer that was lost) or replayed must not
// reach the node that has just taken over and send the role, and every call with it, back again.
const switchCooldown = 2 * time.Minute

func (n *Node) switchAsked(now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return !n.switchUntil.IsZero() && !now.After(n.switchUntil)
}

// RequestSwitchover asks the active node to hand the role to its standby: the next steps do it if the standby is seen on both paths, ready and reaching the
// gateway, and the request ends after switchoverWait (or when the hand-over is done). It is refused at once for a node that is not active and for a peer that is
// not such a standby, with the reason. Any goroutine may call it.
func (n *Node) RequestSwitchover() error { return n.RequestSwitchoverConfirmed("") }

// askSwitchoverLocked makes a request for a switchover that stands for the time, or refuses it with the reason; a path that is
// skipped (its addresses change) need not be alive. The caller holds n.mu.
func (n *Node) askSwitchoverLocked(now time.Time, p Peer, stand time.Duration, skipLink, skipSecond bool) error {
	switch {
	case !n.pub.Ready || n.pub.Role != Active:
		return errors.New("this node is not the active node of the pair")
	case now.Sub(n.changedAt) < switchCooldown:
		return fmt.Errorf("this node became active less than %s ago: a switchover is not repeated at once", switchCooldown)
	case (skipLink || skipSecond) && ((!p.OnLink && !skipLink) || (!p.OnSecond && !skipSecond)):
		return errors.New("the standby is not seen on the heartbeat path that does not change")
	case !skipLink && !skipSecond && (!p.OnLink || !p.OnSecond):
		return errors.New("the standby is not seen on both heartbeat paths")
	case p.Role != Standby:
		return errors.New("the peer is not a standby")
	case !p.Ready || !p.Fresh:
		return errors.New("the standby says it is not ready to take over")
	case !p.GatewayKnown || !p.Gateway:
		return errors.New("the standby does not reach the gateway")
	}
	n.switchUntil, n.switchSince, n.switchFailed = now.Add(stand), now, time.Time{}
	return nil
}

// switchPeerEvery is the least time between two switchover requests of the peer, whatever came of the first: a standby that asks in a loop does not make the active
// node check, and then hand over, at the rate it asks.
const switchPeerEvery = 10 * time.Second

// RequestSwitchoverFromPeer is the request of the peer's standby, which an operator asked to take the role: it comes over the authenticated link of the pair (a
// request of the peer is the only one that is ever taken from it) and gets the same answer as RequestSwitchover gives an operator on this node, with the words
// turned to the one who asks. The peer must be seen as a standby by this node's own heartbeats, not only say so in the request.
func (n *Node) RequestSwitchoverFromPeer() error { return n.RequestSwitchoverFromPeerConfirmed("") }

// RequestSwitchoverFromPeerConfirmed is RequestSwitchoverFromPeer with the phrase that a person typed on the standby.
func (n *Node) RequestSwitchoverFromPeerConfirmed(phrase string) error {
	now := n.Now()
	n.mu.Lock()
	if !n.peerAskAt.IsZero() && now.Sub(n.peerAskAt) < switchPeerEvery && !now.Before(n.peerAskAt) {
		n.mu.Unlock()
		return errors.New("a switchover was asked a moment ago: wait a few seconds")
	}
	n.peerAskAt = now
	active := n.pub.Ready && n.pub.Role == Active
	n.mu.Unlock()
	if !active {
		return errors.New("this node is not the active node of the pair: a switchover is asked of the active node")
	}
	return n.RequestSwitchoverConfirmed(phrase)
}

func (n *Node) quiesced() bool { return n.Quiesced != nil && n.Quiesced() }

// look reads the peer and keeps what follows from it: that it was heard, the highest term seen, the loss of the peer (a new episode each time it goes silent) and
// the end of a hand-over once an active peer of a higher term is seen.
func (n *Node) look(now time.Time) (Peer, bool) {
	p := n.Peers.Peer(now)
	seen := p.OnLink || p.OnSecond
	if seen {
		if n.silent || n.seenSince.IsZero() {
			n.seenSince = now
		}
		if n.fence == FenceDone && n.Fence != nil {
			n.fence = FenceNotTried // "powered off" is no longer true once the peer has been heard
		}
		if n.fence == FenceFailed && n.Policy != HoldOnFenceFailure {
			// a fence that failed lets "promote" take the role: not over a peer that was heard after it. The next silence is fenced again
			n.fence, n.fenceHeard, n.fenceFails, n.fenceCause = FenceNotTried, true, 0, ""
		}
		n.peerHeard, n.silent = true, false
		n.maxTerm = max(n.maxTerm, p.Term)
		if p.Role == Active {
			n.peerLed = true
			n.yields, n.waits = n.givesWay(now) // before this step says anything
		}
		if n.handedOver && p.Role == Active && p.Term > n.handoverTerm {
			n.handedOver = false
		}
	} else if !n.silent {
		n.silent = true
		n.silentAt = now
		// a peer that was seen for a short time between two silences is the same loss: a flapping peer is not fenced at every flap. The tracker keeps a path
		// alive for the dead time after the last heartbeat, so a sighting counts only when it lasted longer than twice that.
		if n.episode == 0 || now.Sub(n.seenSince) >= 2*n.Dead {
			n.episodes++
			n.episode = n.episodes
			n.fence, n.fenceFor = FenceNotTried, n.episode
			n.fenceFails, n.fenceCause, n.fenceHeard = 0, "", false
			if n.Fence == nil {
				n.fence = FenceNone
			}
		}
	}
	if seen && now.Sub(n.offAt) > n.Dead { // heard after it: a path counts as alive for the dead time after the last heartbeat
		n.offAt = time.Time{}
	}
	n.remember(now, p)
	if n.moved && seen && now.Sub(n.seenSince) >= max(time.Second, n.Dead/2) { // the peer hears this node, and has looked at least twice: a dead time has five heartbeats
		n.moved = false
	}
	n.checkTakeover(now, seen)
	n.checkOff(now, seen)
	return p, seen
}

// holdAfterGateway starts the wait of a standby whose gateway came back: only when the peer went silent after the gateway was lost (the outage can then explain the
// silence: the node was deaf as well as blind), and once for each silence of the peer (a new wait needs the peer to have been heard in between, which proves it is alive), so that a gateway that flaps cannot hold a takeover for ever.
func (n *Node) holdAfterGateway(now time.Time) {
	if !n.silent || n.silentAt.Before(n.gwLostAt) || n.holdFor.Equal(n.silentAt) {
		return
	}
	n.holdFor, n.holdUntil = n.silentAt, n.gwBackAt.Add(n.Dead)
	if n.Logf != nil {
		n.Logf("osbc-ha: the gateway is back: waiting %s to hear node %d before taking its silence for a dead peer", n.Dead, n.PeerID)
	}
}

// take takes the addresses; a failed announcement leaves them held and is retried.
func (n *Node) take(ctx context.Context) error {
	err := n.VIP.Take(ctx)
	switch {
	case err == nil:
		n.pendRelease, n.announcePend = false, false
	case errors.Is(err, ErrAnnounce):
		n.pendRelease, n.announcePend = false, true
	case n.role != Active:
		n.pendRelease = true // a take that failed may have left part of the set: it is released again
	}
	return err
}

// A fence that failed is tried again after fenceRetryAfter (owner, 2026-12-22: the pair must recover by itself when the controller of the peer answers again).
// The higher id waits fenceRetryMore longer, so that two standbys that do not hear each other do not go on trying in the same second.
const (
	fenceRetryAfter = 30 * time.Second
	fenceRetryMore  = 10 * time.Second
)

func (n *Node) fenceRetry() time.Duration {
	if n.ID > n.PeerID {
		return fenceRetryAfter + fenceRetryMore
	}
	return fenceRetryAfter
}

// fenceDue says whether a fence that failed is to be tried again: the site chose to hold, and the peer has been silent for the whole wait (one that was heard for a
// moment is coming up). Whether this node may fence at all is still for Decide.
func (n *Node) fenceDue(now time.Time) bool {
	if !n.gw || (!n.gwBackAt.IsZero() && now.Sub(n.gwBackAt) < n.Dead) {
		// a node that was cut off itself has not had the time to hear its peer. No longer than that: the try listens too, and a gateway that misses a
		// probe now and then must not put it off for ever
		return false
	}
	return !n.waitsForLower(now) && n.Policy == HoldOnFenceFailure && n.Fence != nil && n.fence == FenceFailed && n.fenceFor == n.episode && n.silent && n.role == Standby &&
		!now.Before(n.fenceAgain) && now.Sub(n.silentAt) >= n.fenceRetry()
}

// errPeerHeard ends a fence before the power off.
var errPeerHeard = errors.New("ha: the peer is heard again: it is not powered off")

// The most a try listens for the peer, on the lower and the higher id: the fence as a whole has fenceTotalTime.
const (
	maxListen     = 15 * time.Second
	maxListenMore = 5 * time.Second
	listenStep    = 200 * time.Millisecond
)

// listenFirst says whether a try listens for the peer before the power off: one failed or was ended by the peer before, or the network of this node came back a moment
// ago (after the peer went silent), so that the silence may be this node's own.
func (n *Node) listenFirst() bool {
	return n.fenceFails > 0 || n.fenceHeard || (n.gwBackAt.After(n.silentAt) && n.Now().Sub(n.gwBackAt) < n.fenceRetry())
}

// powerOffCheck is asked by the fence once it has the controller and before it gives the order: a peer that is heard by then is not powered off. When
// listenFirst says so it also listens for the dead time first: the controller may answer again because the network of this node is back, and then the peer is heard in a moment. The
// higher id listens longer, so that of two standbys that find each other again neither is powered off by the other. It runs in the step, as the fence does.
func (n *Node) powerOffCheck(again bool) func(context.Context) error {
	return func(ctx context.Context) error {
		var left time.Duration
		if again {
			left = min(n.Dead, maxListen)
			if n.ID > n.PeerID {
				left = min(2*n.Dead, maxListen+maxListenMore)
			}
		}
		for {
			if p := n.Peers.Peer(n.Now()); p.OnLink || p.OnSecond || n.goodbyes() != n.byes { // or it was heard since the last look, and goes to other addresses
				return errPeerHeard
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if left <= 0 {
				return nil
			}
			d := min(left, listenStep)
			left -= d
			if n.Listen != nil {
				n.Listen(ctx, d)
				continue
			}
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}
	}
}

// probeGateway asks the gateway and keeps the answer, and when it was lost or came back.
func (n *Node) probeGateway(ctx context.Context) error {
	gw := n.Gateway(ctx)
	if err := ctx.Err(); err != nil {
		return err // a probe cut short by the stop says nothing about the gateway
	}
	n.countGateway(n.Now(), gw)
	if gw != n.gw { // the probe may take a while: the time is read after it
		n.Peers.GatewayChanged()
		n.gw = gw
		if !gw {
			n.gwLostAt = n.Now()
		} else {
			n.gwBackAt = n.Now()
		}
	}
	return nil
}

// Step looks at the peer and the gateway and does what the arbiter says.
func (n *Node) Step(ctx context.Context) error {
	if !n.started {
		return errors.New("ha: the node has not started")
	}
	if err := ctx.Err(); err != nil {
		return err // a node that is stopping does not probe, decide or fence
	}
	var errs []error
	n.yields, n.waits = n.givesWay(n.Now())
	n.q = n.quiesced() // once for the step: the decision, the readiness and the alarm must agree
	if err := n.probeGateway(ctx); err != nil {
		return err
	}
	now := n.Now()
	n.expireSwitchover(now)
	if n.pendRelease && n.role != Active {
		if err := n.VIP.Release(ctx); err != nil {
			errs = append(errs, err)
		} else {
			n.pendRelease = false
		}
	}
	p, seen := n.look(now)
	if n.gw && !n.gwBackAt.IsZero() && now.Sub(n.gwBackAt) < n.Dead {
		n.holdAfterGateway(now) // after look: the silence may be seen in this very step
	}
	// A statement does not rest on a failure of long ago, and never on one in which the controller said that the peer is on: the fence is tried once more first.
	if n.fenceDue(now) || (n.fence == FenceFailed && (n.fenceOn || !now.Before(n.fenceAgain)) && (n.takeoverDue(now) || n.keptOff(now))) || (n.fence == FenceFailed && n.fenceEarly && !n.waitsForLower(now)) {
		n.fence = FenceNotTried
	}
	in := n.input(now, p)
	act := Decide(in)
	fencing := act == FenceThenPromote || act == AskThenPromote
	if !fencing && n.fence == FenceNotTried && n.fenceFails > 0 {
		n.fence = FenceFailed // not now (no gateway, quiesced): it stays a fence that failed
	}
	if fencing {
		if err := ctx.Err(); err != nil {
			return err
		}
		n.fence, n.fenceFor, n.fenceEarly = FenceRunning, n.episode, n.waitsForLower(now)
		n.publish(Promoting, false) // the peer treats a node that is fencing as active
		// the status file says so too before the fence starts (a fence takes most of a minute): the helper that quiesces a standby believes that file
		if err := n.sync(now, p, seen, in.Settled, n.fenceFails > 0); err != nil && n.Logf != nil {
			n.Logf("osbc-ha: the status could not be written before the fence: %s", oneLine(err.Error()))
		}
		// the fence has its own limits and does not stop with the step
		fctx := context.WithoutCancel(ctx)
		if act == AskThenPromote {
			fctx = withAskOnly(fctx)
		} else {
			fctx = withPowerOffCheck(fctx, n.powerOffCheck(n.listenFirst()))
		}
		asked := n.Now()
		err := n.Fence(fctx)
		if n.fenceOn = errors.Is(err, errPeerOn); n.fenceOn && n.takeoverStands() {
			n.endTakeover(n.Now(), fmt.Sprintf("the controller of node %d says that it is powered on: power it off first", n.PeerID))
		}
		if n.fenceOn {
			n.offAt = time.Time{} // somebody has switched it on
			n.forgetOff("its controller says that it is powered on")
		}
		if n.fenceOn && act == AskThenPromote {
			n.fence = FenceNotTried // that was an answer to the person, not a fence that failed
		} else if errors.Is(err, errPeerHeard) && n.Policy != HoldOnFenceFailure {
			// nothing failed: with "promote" a failed fence is followed by taking the role, which a peer that was just heard must not see
			n.fence, n.fenceHeard = FenceNotTried, true
			if n.Logf != nil {
				n.Logf("osbc-ha: node %d is heard again: it is not powered off", n.PeerID)
			}
		} else if err != nil {
			n.fence = FenceFailed
			n.fenceFails++
			n.fenceAgain = n.Now().Add(n.fenceRetry())
			if cause := oneLine(err.Error()); cause != n.fenceCause {
				n.fenceCause = cause
				if n.Logf != nil {
					n.Logf("osbc-ha: the fence of node %d failed: %s", n.PeerID, cause)
				}
			}
		} else {
			n.fence, n.fenceFails, n.fenceCause, n.fenceHeard = FenceDone, 0, "", false
			if act == FenceThenPromote {
				n.offAt = n.Now()
				n.confirmOff(offController, n.Now()) // it was on until the order worked, and may have spoken until then
			} else if n.lastSign().Before(asked) { // an answer says how it was when it was asked
				n.confirmOff(offController, asked)
			}
			n.logf("osbc-ha: node %d is powered off: its controller confirms it", n.PeerID)
		}
		if err := ctx.Err(); err != nil {
			n.publish(n.role, false) // stopped during the fence: nothing is taken, and the node says what it is
			return err
		}
		if n.fence == FenceFailed { // "promote" would act on the gateway as it was before the fence, most of a minute ago
			if err := n.probeGateway(ctx); err != nil {
				n.publish(n.role, false)
				return err
			}
		}
		now = n.Now()
		p, seen = n.look(now) // the peer may have come back while the fence ran
		in = n.input(now, p)
		act = Decide(in)
	}
	holding := false
	if act != Demote {
		n.handoverFail = false
	}
	switch act {
	case Promote:
		if err := n.take(ctx); err != nil && !errors.Is(err, ErrAnnounce) {
			errs = append(errs, fmt.Errorf("ha: the virtual addresses could not be taken: %w", err))
		} else {
			if err != nil {
				errs = append(errs, err)
			}
			why := "the peer is silent and was fenced"
			if !seen && n.off.kept {
				why = "the peer is silent, and before the last crash of this service " + n.offText()
				if n.Fence != nil {
					why += "; the controller gives no answer now"
				}
			} else if seen && in.HandedOver {
				why = "this node takes the role back: the peer did not take it"
				if p.GatewayKnown && !p.Gateway {
					why += ", and says that it has no gateway either"
				}
			} else if seen {
				why = "the peer is a standby and this node takes the role"
			} else if n.fence != FenceDone && in.Takeover {
				why = "the peer is silent and could not be fenced: a person said that it is powered off"
			} else if n.fence == FenceDone && in.Takeover {
				why = "a person said that the peer is powered off, and its controller confirms it"
			} else if n.fence != FenceDone {
				why = "the peer is silent and could not be fenced: the site chose to take over"
			}
			if n.off.kept {
				n.confirmOff(n.off.how, now)
			} else if !seen && in.Takeover && n.fence != FenceDone {
				n.confirmOff(offHand, now)
			}
			n.mu.Lock()
			n.switchUntil, n.setAsk = time.Time{}, "" // a request is for the node that was active when it was made
			n.tkAt, n.tkFailed, n.tkWhy = time.Time{}, time.Time{}, ""
			n.mu.Unlock()
			if in.HandedOver {
				n.settingsFailed(n.setHanded, errSettingsNotTaken)
			}
			n.setHanded = ""
			n.role, n.term, n.handedOver, n.lastChange, n.lastHeld = Active, max(n.maxTerm, n.term)+1, false, now, now
			n.failoverAt, n.failoverText = now, fmt.Sprintf("node %d is active (term %d): %s", n.ID, n.term, why)
			n.noteChange(now, "this node became active: "+why)
		}
	case Demote:
		n.mu.Lock()
		asked := !n.switchUntil.IsZero()
		settings := n.setAsk
		n.switchUntil, n.setAsk = time.Time{}, "" // asked once: whatever follows, the request is spent
		n.mu.Unlock()
		split := seen && p.Role == Active
		if !split && now.Before(n.nextHandover) {
			break // a hand-over that failed is not tried again at once
		}
		if split {
			n.splitAt = now
			n.role = Standby // the peer has the higher term: this node stops claiming the role at once
		}
		rctx, rcancel := context.WithTimeout(ctx, stopTime) // the management service holds commits back for as long as this may take (SettingsHold)
		err := n.VIP.Release(rctx)
		rcancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("ha: the virtual addresses could not be released: %w", err))
			if split {
				n.pendRelease = true
			} else { // a hand-over is voluntary: the node stays active with the whole set back on, and tries again later
				n.handoverFail, n.nextHandover = true, now.Add(checkHeldEvery)
				n.settingsFailed(settings, errSettingsNotReleased)
				if terr := n.take(ctx); terr != nil {
					errs = append(errs, terr)
				}
			}
		} else {
			n.handoverTerm, n.setHanded = n.term, settings
			n.handedOver, n.handoverFail = !split, false
			n.role, n.lastChange, n.lastHeld = Standby, now, now
			n.gaveUp()
			switch {
			case split:
				n.noteChange(now, "this node became standby: the peer is active with the higher term")
			case asked && settings != "":
				n.noteChange(now, "this node became standby: it handed the role over to take its changed HA settings")
			case asked:
				n.noteChange(now, "this node became standby: an operator asked for a switchover")
			default:
				n.noteChange(now, "this node became standby: it handed the role to its peer (it lost the gateway and the peer reaches it)")
			}
		}
		if split {
			n.lastChange = now
		}
	case Wait:
		holding = true
	}
	if n.role == Active && seen && p.Role == Active {
		n.splitAt = now
	}
	n.mu.Lock()
	n.tkOffer = !seen && (holding || in.Settled && n.gw && !n.q && n.waitText(now) != "") // a person who knows that the peer is dead need not wait
	n.mu.Unlock()
	errs = append(errs, n.checkAddresses(ctx, now)...)
	n.noteActive(now)
	n.noteOff(now)
	n.noteLeads(now, p, seen)
	n.publish(n.role, in.Settled && n.gw && (!in.Quiesced || n.role == Active)) // an active node that is quiesced can still hand over;  before the alarms are synced: the status file says what the node is now, not what it was a step ago
	if err := n.sync(now, p, seen, in.Settled, holding); err != nil {
		errs = append(errs, fmt.Errorf("ha: the alarms could not be updated: %w", err))
	}
	return errors.Join(errs...)
}

// checkAddresses retries an announcement that failed and, now and then, compares what the node holds with its role: an active node takes an address that is gone,
// a standby lets go of one it holds.
func (n *Node) checkAddresses(ctx context.Context, now time.Time) []error {
	var errs []error
	if n.role == Active && n.announcePend {
		if err := n.take(ctx); err != nil {
			errs = append(errs, err)
		}
		return errs
	}
	if now.Sub(n.lastHeld) < checkHeldEvery {
		return nil
	}
	n.lastHeld = now
	have, total, err := n.VIP.Present(ctx)
	if err != nil {
		return []error{fmt.Errorf("ha: the virtual addresses could not be checked: %w", err)}
	}
	switch {
	case n.role == Active && have < total:
		if err := n.take(ctx); err != nil {
			errs = append(errs, err)
		}
	case n.role != Active && have > 0 && !n.pendRelease:
		if err := n.VIP.Release(ctx); err != nil {
			n.pendRelease = true
			errs = append(errs, err)
		}
	}
	return errs
}

// SetSessionsWritable is what the probe of the peer's session database found (the probe runs on a loop of its own, not in a step): false with the reason when the
// database does not take a write. It is told as an alarm while the peer is heard.
func (n *Node) SetSessionsWritable(ok bool, why string) {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	n.sessBad, n.sessWhy, n.sessAt = !ok, clipReply(why), n.Now()
}

// SetMediaOwned is what the keeper of the media relay found (media.go; a loop of its own): false with the reason when the relay's sessions are not as the role of
// this node wants them.
func (n *Node) SetMediaOwned(ok bool, why string) {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	if n.mediaWhy = ""; !ok {
		n.mediaWhy = clipReply(why)
	}
}

func (n *Node) mediaState() (why string, missing [2]int) {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	return n.mediaWhy, n.missing
}

// SetSessionsMissing is what the comparison of the two nodes' media sessions found (sessionsync.go).
func (n *Node) SetSessionsMissing(compared bool, calls, emergency int) {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	n.compared, n.missing = compared, [2]int{calls, emergency}
}

// sessionsState is what the probe found, as long as it found it after the peer was last heard again: a finding made while the peer was away (the database was
// away with it) is not news about the database of a peer that is back.
func (n *Node) sessionsState(seenSince time.Time) (bool, string) {
	n.sessMu.Lock()
	defer n.sessMu.Unlock()
	return n.sessBad && !seenSince.IsZero() && !n.sessAt.Before(seenSince), n.sessWhy
}

func (n *Node) sync(now time.Time, p Peer, seen, settled, holding bool) error {
	var c []alarm.Condition
	add := func(id, detail string) { c = append(c, alarm.Condition{ID: id, Key: conditionKey, Detail: detail}) }
	if settled {
		switch {
		case !seen:
			d := fmt.Sprintf("node %d cannot hear node %d on either path", n.ID, n.PeerID)
			if why := n.waitText(now); why != "" {
				d += ": " + why
			}
			add("ha.peer.lost", d)
		case !p.OnLink || !p.OnSecond:
			add("ha.path.lost", fmt.Sprintf("node %d hears node %d on one path only", n.ID, n.PeerID))
		}
	}
	if !seen {
		n.heardSince = time.Time{}
	} else if n.heardSince.IsZero() {
		n.heardSince = now
	}
	if seen {
		if bad, why := n.sessionsState(n.heardSince); bad {
			add("ha.sessions.unwritable", fmt.Sprintf("node %d cannot write to the session database of node %d, so the media of calls made from now on would be lost in a failover: %s", n.ID, n.PeerID, why))
		}
	}
	why, missing := n.mediaState()
	if why != "" {
		add("ha.media.owner", fmt.Sprintf("node %d: %s", n.ID, why))
	}
	lacks := n.ID
	if m, _ := n.media(Active); n.role == Active { // both nodes say it: a person looks at the active one
		lacks, missing = n.PeerID, [2]int{m.Missing, m.Emergency}
	}
	switch {
	case missing[1] > 0:
		add("ha.sessions.missing.emergency", fmt.Sprintf("%d calls that are up would have no audio after a takeover by node %d; %d of them are emergency calls or may be", missing[0], lacks, missing[1]))
	case missing[0] > 0:
		add("ha.sessions.missing", fmt.Sprintf("%d calls that are up would have no audio after a takeover by node %d", missing[0], lacks))
	}
	if kept := n.sessionsKept(); kept > 0 {
		add("ha.sessions.unproven", fmt.Sprintf("node %d: %d media sessions that the active node does not have stay, because nothing proves that their calls have ended", n.ID, kept))
	}
	if !n.gw {
		add("ha.gateway.lost", fmt.Sprintf("node %d cannot reach the gateway", n.ID))
	}
	if !n.failoverAt.IsZero() && now.Sub(n.failoverAt) < noticeFor {
		add("ha.failover", n.failoverText)
	}
	if !n.splitAt.IsZero() && now.Sub(n.splitAt) < noticeFor {
		add("ha.split.brain", fmt.Sprintf("both nodes said they were active; the higher term (then the lower id) stays active; this is node %d", n.ID))
	}
	if n.fenceFails > 0 && n.silent && n.role != Active {
		add("ha.fence.failed", fmt.Sprintf("node %d could not confirm that node %d is powered off", n.ID, n.PeerID))
	}
	if holding && !seen && n.formed { // a pair that has not formed has an alarm of its own
		add("ha.fence.hold", fmt.Sprintf("node %d does not take over by itself: node %d is silent and is not confirmed powered off (the fence failed, or there is none, and the site chose to hold). %s", n.ID, n.PeerID, n.byHand()))
	}
	if why := n.unformedAlarm(seen, settled); why != "" {
		add("ha.pair.unformed", why)
	}
	if why := n.refusedAlarm(now); why != "" {
		add("ha.heartbeat.refused", why)
	}
	if why := n.crashAlarm(now); why != "" {
		add("ha.service.crashed", why)
	}
	if n.role == Active && n.q {
		add("ha.active.quiesced", fmt.Sprintf("node %d is the active node and is quiesced: it refuses new calls, 911 included; resume it, or switch over to the standby", n.ID))
	}
	if n.role != Active && n.q {
		add("ha.standby.quiesced", fmt.Sprintf("node %d is quiesced and does not take over: the pair has no failover until an operator resumes it", n.ID))
	}
	if why := n.settingsAlarm(now, p); why != "" {
		add("ha.settings.pending", why)
	}
	if n.pendRelease || n.handoverFail {
		add("ha.release.failed", fmt.Sprintf("node %d could not release the virtual addresses (as a standby, or to hand over to its peer): it keeps trying", n.ID))
	}
	n.lastConds = c
	return n.Alarms.Sync(haAlarmIDs, c)
}

// stopReleases is how often a stop tries to take the addresses off, within the time it is given.
const stopReleases = 5

// Stop is the stop hook, called by the goroutine of Step after its last Step. An active node gives its addresses up and, once that has worked, says it is a standby
// that handed over (HandedOver: its peer takes over at once, without a fence); one that cannot release them stays active and says so, and its peer will find it
// silent and fence it. A standby gives up what it holds, and goes on saying that it handed over if it did and the peer has not taken the role yet. The heartbeats must go on for a moment after this for the peer to hear it
// (Service does that). An error is a release that failed: the caller reports it.
func (n *Node) Stop(ctx context.Context) error {
	if !n.started {
		return nil
	}
	wasActive := n.role == Active
	err := n.VIP.Release(ctx)
	for try := 1; err != nil && try < stopReleases && ctx.Err() == nil; try++ { // a node that ends with its addresses on is powered off by its peer
		if n.Logf != nil {
			n.Logf("osbc-ha: the addresses could not be released at stop, trying again: %s", oneLine(err.Error()))
		}
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
			err = n.VIP.Release(ctx)
		}
	}
	switch {
	case wasActive && err != nil:
		n.publish(Active, false)
		return err
	case wasActive:
		n.role, n.handedOver, n.handoverTerm = Standby, true, n.term
		n.pendRelease, n.announcePend = false, false
	default:
		// a hand-over that a step or an earlier Stop made and the peer has not acted on yet goes on being said, unless an address may still be on
		n.handedOver = n.handedOver && err == nil
		n.pendRelease = err != nil
	}
	n.publish(Standby, false)
	if n.lastConds != nil || n.Alarms != nil {
		// the status file must not go on saying "active" after the node has let go: it says what the node is now
		if serr := n.Alarms.Sync(haAlarmIDs, n.lastConds); serr != nil {
			err = errors.Join(err, fmt.Errorf("ha: the status could not be written at stop: %w", serr))
		}
	}
	return err
}

// PeerTookOver says whether the peer is heard Active with a term above the one this node held when it handed over: the hand-over is done.
func (n *Node) PeerTookOver() bool {
	p := n.Peers.Peer(n.Now())
	return (p.OnLink || p.OnSecond) && p.Role == Active && p.Term > n.handoverTerm
}
