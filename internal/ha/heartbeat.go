// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// The heartbeat: what the two nodes tell each other on both paths every interval. It is a fixed-size message, authenticated with a key both nodes hold
// (HMAC-SHA256: whoever can reach the heartbeat network cannot hold a node in standby or force a take-over), and it carries what Decide needs of the peer:
// the role, the term, whether the node reaches the gateway, whether it can take over, whether it handed over on gateway loss, and an echo of the newest
// heartbeat it has heard (which tells the sender that its own loss of the gateway is older than the report: Peer.Fresh).
//
// Clock: every time given to the Tracker must be the process's own time.Now(), unmodified (the Runner does so): its monotonic reading is what keeps a wall clock
// that steps (NTP, a spoofed time source) from freezing or skipping the tracker's time; a time without one, mixed in, can freeze it. The monotonic clock of Linux
// stops while the machine is suspended: a node that was paused (a VM, a suspend) must be restarted as a new process rather than resumed.
//
// A path's OnLink or OnSecond means "this node's heartbeats were heard and a heartbeat of the peer's made since proves a round trip", with the echo shared by the
// two paths (the echo is of the newest heartbeat heard on either): a path that fails in one direction only can still look alive here while the peer sees it
// lost. A send failure is therefore reported by the runner (OnSendError) for an alarm. While a node has not yet had a heartbeat of its peer proved, a recording of
// an earlier process of the peer that it holds back can still be taken until the real heartbeats prove; it is no older than the dead time, and the real
// process replaces it at once.
// Liveness is proved by a round trip, not by arrival: a path counts as alive only for a heartbeat that echoes one of this node's own heartbeats sent within the
// dead time (a message cannot echo what had not been sent when it was made), so whoever can record, delay or replay heartbeats cannot keep a dead peer looking
// alive, nor present a recording to a node that has just restarted. A heartbeat that is not yet proved (the peer has not heard this process yet) still carries
// state and is kept, but the peer is reported only while a path is alive. The epoch of the peer is taken tentatively until a heartbeat proves it by echoing this
// process; from then on an earlier epoch is refused and a later one is taken only on a proved heartbeat, so a recording of a future epoch cannot lock the peer out.
//
// A process has an epoch that only grows (NextEpoch: the clock, and at least one more than the last one stored, so a restart with a clock that went back is
// still newer), and counts its heartbeats. A heartbeat of an earlier epoch is never accepted again; on one path a heartbeat that is not beyond the last one of
// that path is a replay, and does not make the path look alive. The state is taken from the newest heartbeat of the two paths by sequence, so one that was
// delayed on the slower path never overrides a newer one.
//
// Layout (big endian): version, node id, role, flags (gateway, ready, handed over), epoch, sequence, term, echoed epoch, echoed sequence, MAC of all of it.
const (
	KeySize     = 32
	MessageSize = 4 + 8*5 + 32
	version     = 1
)

// The flags of the heartbeat.
const (
	flagGateway    = 1
	flagReady      = 2
	flagHandedOver = 4
	flagPathLink   = 8 // the path the heartbeat was made for: under the MAC, so one copied onto the other path is refused
	flagPathSecond = 16
	// flagQuiesced says the node is quiesced by an operator (it refuses new calls); flagQuiesceKnown says the sender knows to say so, so that a heartbeat of an
	// older version (which sets neither) is "not known" and not "not quiesced". Both are under the MAC.
	flagQuiesced     = 32
	flagQuiesceKnown = 64
	// flagMoves says that the node ends and starts again on other addresses of the paths, or has just started on others (an older version neither says nor knows it).
	flagMoves = 128
)

func pathFlag(p Path) byte {
	if p == PathSecond {
		return flagPathSecond
	}
	return flagPathLink
}

// Path is a heartbeat path.
type Path int

// The two paths.
const (
	PathLink Path = iota
	PathSecond
)

// State is what a node says of itself.
type State struct {
	Role       Role
	Term       uint64
	Gateway    bool
	Ready      bool
	HandedOver bool
	// Quiesced is whether an operator has quiesced the node (it refuses new calls). It is always sent, so the peer knows it.
	Quiesced bool
	Moves    bool // it ends, and starts again on other addresses of the paths
}

type lastHeard struct {
	epoch, seq uint64
	at         time.Time
	live       bool      // proved by a round trip at `at`
	heardAt    time.Time // when a heartbeat last arrived on the path (any, proved or not)
}

type sent struct {
	seq uint64
	at  time.Time
}

type newest struct {
	quiesceKnown       bool
	have               bool
	at                 time.Time // when it arrived
	epoch, seq         uint64
	st                 State
	echoEpoch, echoSeq uint64
}

// Tracker is one node's side of the heartbeats.
type Tracker struct {
	mu        sync.Mutex
	id        int
	key       []byte
	epoch     uint64
	dead      time.Duration
	seq       uint64 // the last sent
	lostSeq   uint64 // the first sequence number sent after the last change of the gateway (0: none)
	peerEpoch uint64
	proven    bool // peerEpoch was proved by a heartbeat that echoed this process
	ring      []sent
	paths     [2]lastHeard
	news      newest
	conflicts int
	byes      uint64
	provedAt  time.Time // when a heartbeat of the epoch held last proved a round trip (arrival)
	clock     time.Time // the latest time given: a clock that goes back is not believed
	sign      sign
}

// sign is the last authentic heartbeat of the peer that was not seen before, whether or not it proves a round trip.
type sign struct {
	epoch, seq uint64
	at         time.Time
}

// What a heartbeat is refused for, where the caller tells the reasons apart.
var (
	errNotAuthentic = errors.New("ha: the heartbeat is not authentic")
	errOwnID        = errors.New("ha: a heartbeat with this node's own id")
)

// LastSign is when an authentic heartbeat of the peer last arrived on either path, also one that proves no round trip or whose state is not taken (zero: none
// has). A peer that is heard one way only is not "seen", but it is powered on, and nobody may take over by hand from it.
func (t *Tracker) LastSign() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sign.at
}

// Goodbyes counts the heartbeats in which the peer said that it runs, or will run, on other addresses. A step can take most of a minute (a fence), and the peer may have
// said it and gone on meanwhile.
func (t *Tracker) Goodbyes() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.byes
}

// clamp keeps the times the tracker uses from going back: a heartbeat proved at a time is not made alive again by a clock that stepped back. The caller gives
// time.Now() unmodified, whose monotonic reading makes the clock of the process steady.
func (t *Tracker) clamp(now time.Time) time.Time {
	if now.Before(t.clock) {
		return t.clock
	}
	t.clock = now
	return now
}

// Dead is the time a path may be silent.
func (t *Tracker) Dead() time.Duration { return t.dead }

// NewTracker makes the tracker of node id (1 or 2) with the shared key and the epoch of this process.
func NewTracker(id int, key []byte, epoch uint64, dead time.Duration) (*Tracker, error) {
	if id != 1 && id != 2 {
		return nil, errors.New("ha: the node id is 1 or 2")
	}
	if err := checkKey(key); err != nil {
		return nil, err
	}
	if dead <= 0 {
		return nil, errors.New("ha: the dead time is positive")
	}
	if dead > time.Hour {
		return nil, errors.New("ha: the dead time is at most an hour")
	}
	// the key of the heartbeats is derived from the shared one with a label, so that the same key can serve another purpose without one message standing for the other
	d := hmac.New(sha256.New, key)
	d.Write([]byte("osbc-ha-heartbeat-v1"))
	return &Tracker{id: id, key: d.Sum(nil), epoch: epoch, dead: dead}, nil
}

// NextEpoch is the epoch of a process that starts now: the clock, and at least one more than the last one (stored by the caller), so it only grows. A clock
// before 1970 counts as 0, and the largest epoch does not wrap.
func NextEpoch(last uint64, now time.Time) uint64 {
	var e uint64
	if n := now.UnixNano(); n > 0 {
		e = uint64(n) //nolint:gosec // positive
	}
	if e <= last {
		if last == ^uint64(0) {
			return last
		}
		e = last + 1
	}
	return e
}

func (t *Tracker) mac(b []byte) []byte {
	m := hmac.New(sha256.New, t.key)
	m.Write(b)
	return m.Sum(nil)
}

// Build is the next heartbeat.
func (t *Tracker) Build(s State, now time.Time) []byte { return t.BuildFor(PathLink, s, now) }

// BuildFor is the next heartbeat, made for a path: a heartbeat that is copied onto the other path is refused there.
func (t *Tracker) BuildFor(p Path, s State, now time.Time) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	now = t.clamp(now)
	t.seq++
	t.ring = append(t.ring, sent{t.seq, now})
	for len(t.ring) > 0 && (now.Sub(t.ring[0].at) > 2*t.dead || len(t.ring) > 4096) {
		t.ring = t.ring[1:]
	}
	b := make([]byte, 0, MessageSize)
	flags := pathFlag(p)
	if s.Gateway {
		flags |= flagGateway
	}
	if s.Ready {
		flags |= flagReady
	}
	if s.HandedOver {
		flags |= flagHandedOver
	}
	flags |= flagQuiesceKnown
	if s.Quiesced {
		flags |= flagQuiesced
	}
	if s.Moves {
		flags |= flagMoves
	}
	b = append(b, version, nodeByte(t.id), roleByte(s.Role), flags)
	for _, v := range []uint64{t.epoch, t.seq, s.Term, t.news.epoch, t.news.seq} {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	return append(b, t.mac(b)...)
}

// GatewayChanged tells the tracker that this node has just lost the gateway, or has it back: a report of the peer is fresh only once the peer has heard a heartbeat
// sent after that. What the peer said before, it said without knowing it, and may act on it itself.
func (t *Tracker) GatewayChanged() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lostSeq = t.seq + 1
}

// Conflicts is how many authentic heartbeats carried this node's own id (a copied configuration): the caller alarms on it.
func (t *Tracker) Conflicts() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conflicts
}

// Receive takes a heartbeat that arrived on a path at a time. It refuses what is not authentic, what carries this node's own id, what is of an earlier epoch,
// and what is not beyond the last one of that path.
func (t *Tracker) Receive(p Path, b []byte, now time.Time) error {
	if p != PathLink && p != PathSecond {
		return errors.New("ha: no such path")
	}
	if len(b) != MessageSize || b[0] != version {
		return errors.New("ha: not a heartbeat")
	}
	if !hmac.Equal(t.mac(b[:MessageSize-32]), b[MessageSize-32:]) {
		return errNotAuthentic
	}
	node, role, flags := int(b[1]), roleOf(b[2]), b[3]
	if flags&(flagPathLink|flagPathSecond) != pathFlag(p) {
		return errors.New("ha: a heartbeat made for the other path")
	}
	u := func(i int) uint64 { return binary.BigEndian.Uint64(b[4+8*i:]) }
	epoch, seq, term, echoEpoch, echoSeq := u(0), u(1), u(2), u(3), u(4)
	t.mu.Lock()
	defer t.mu.Unlock()
	now = t.clamp(now)
	if node == t.id {
		if epoch != t.epoch { // a heartbeat of this node itself, sent back, is not a second node
			t.conflicts++
			return errOwnID
		}
		return errors.New("ha: a heartbeat of this node itself, sent back")
	}
	if node != 3-t.id {
		return errors.New("ha: a heartbeat of an unknown node")
	}
	if epoch > t.sign.epoch || (epoch == t.sign.epoch && seq > t.sign.seq) { // a recording that is played again is no sign of life
		t.sign = sign{epoch, seq, now}
	}
	// an echo of a heartbeat this node did not send (a number beyond its own, or one it no longer remembers) proves nothing
	sentAt, known := t.sentAt(echoSeq)
	proved := echoEpoch == t.epoch && echoSeq != 0 && known && echoSeq >= t.recentSeq(now)
	switch {
	case epoch < t.peerEpoch && (!proved || t.anyLive(now) || (!t.provedAt.IsZero() && now.Sub(t.provedAt) <= t.dead)):
		// the epoch only grows while it is tentative (an injected recording of an earlier process cannot push it back), and a lower one is taken only when it
		// proves a round trip and no path of the epoch held is alive (the peer lost its stored epoch)
		return errors.New("ha: a heartbeat of an earlier process of the peer")
	case t.proven && epoch > t.peerEpoch && !proved:
		return errors.New("ha: a heartbeat of a later process of the peer that does not yet echo this one")
	case epoch != t.peerEpoch: // the peer's process started again, or the first heartbeat since this one started
		t.peerEpoch = epoch
		t.paths = [2]lastHeard{}
		t.news = newest{}
		t.provedAt = time.Time{}
	}
	if proved {
		t.proven = true
	}
	sp := &t.paths[p]
	if sp.epoch == epoch && seq <= sp.seq {
		return errors.New("ha: a heartbeat that is not beyond the last one of the path")
	}
	sp.epoch, sp.seq = epoch, seq
	sp.heardAt = now
	if proved {
		// the path is alive from the time this node sent the heartbeat that was echoed: a message cannot be older than that when it was made, so one that was
		// delayed on the way does not live longer than the dead time after it was made
		sp.at, sp.live = sentAt, true
		t.provedAt = now // a lower epoch is refused for a dead time after the last proved heartbeat ARRIVED: a recording cannot be dated before it
	}
	if flags&flagMoves != 0 && proved { // not one that a path held back: it says what was
		t.byes++
	}
	if !t.news.have || seq > t.news.seq {
		t.news = newest{have: true, at: now, epoch: epoch, seq: seq, echoEpoch: echoEpoch, echoSeq: echoSeq,
			st: State{Role: role, Term: term, Gateway: flags&flagGateway != 0, Ready: flags&flagReady != 0, HandedOver: flags&flagHandedOver != 0,
				Quiesced: flags&flagQuiesced != 0, Moves: flags&flagMoves != 0}, quiesceKnown: flags&flagQuiesceKnown != 0}
	}
	return nil
}

// PeerEpoch is the epoch of the peer's process as this node holds it (0: none heard): another one means that the peer's service started again.
func (t *Tracker) PeerEpoch() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.peerEpoch
}

func (t *Tracker) anyLive(now time.Time) bool {
	for _, s := range t.paths {
		if s.live && now.Sub(s.at) <= t.dead {
			return true
		}
	}
	return false
}

// sentAt is when this node sent its heartbeat number seq, and whether it is still remembered.
func (t *Tracker) sentAt(seq uint64) (time.Time, bool) {
	for _, s := range t.ring {
		if s.seq == seq {
			return s.at, true
		}
	}
	return time.Time{}, false
}

// recentSeq is the first heartbeat this node sent within the dead time before now: an echo of it or of a later one proves a message was made in that time. With
// none sent in the time, nothing can be proved.
func (t *Tracker) recentSeq(now time.Time) uint64 {
	for _, s := range t.ring {
		if now.Sub(s.at) <= t.dead {
			return s.seq
		}
	}
	return ^uint64(0)
}

// Peer is what Decide is told of the peer at a time.
func (t *Tracker) Peer(now time.Time) Peer {
	t.mu.Lock()
	defer t.mu.Unlock()
	now = t.clamp(now)
	alive := func(s lastHeard) bool { return s.live && now.Sub(s.at) <= t.dead }
	p := Peer{OnLink: alive(t.paths[PathLink]), OnSecond: alive(t.paths[PathSecond])}
	if !t.news.have || (!p.OnLink && !p.OnSecond) { // what a peer that is not heard last said is not reported
		return p
	}
	n := t.news
	p.Role, p.Term, p.Gateway, p.GatewayKnown, p.Ready, p.HandedOver = n.st.Role, n.st.Term, n.st.Gateway, true, n.st.Ready, n.st.HandedOver
	p.Quiesced, p.QuiescedKnown, p.Moves = n.st.Quiesced, n.quiesceKnown, n.st.Moves
	p.Late = now.Sub(n.at) > t.dead/3
	p.Fresh = t.lostSeq == 0 || (n.echoEpoch == t.epoch && n.echoSeq >= t.lostSeq)
	return p
}

// nodeByte and roleByte are the bytes of a node id and a role on the wire; a value that is none of the known ones goes out as 0 (a role that is not understood).
func nodeByte(id int) byte {
	switch id {
	case 1:
		return 1
	case 2:
		return 2
	}
	return 0
}

func roleByte(r Role) byte {
	switch r {
	case Standby:
		return 1
	case Active:
		return 2
	case Promoting:
		return 3
	}
	return 0
}

func roleOf(b byte) Role {
	switch b {
	case 1:
		return Standby
	case 2:
		return Active
	case 3:
		return Promoting
	}
	return Unknown
}

// PathView is what the tracker knows of one heartbeat path: whether it is alive (a round trip proved within the dead time), whether a heartbeat has been heard
// on it at all since the peer's process began, and how long ago the last one arrived.
type PathView struct {
	Up    bool
	Heard bool
	Ago   time.Duration
}

// Paths is the view of the two paths at a time (indexed by PathLink and PathSecond): for the status of the pair, not for a decision.
func (t *Tracker) Paths(now time.Time) [2]PathView {
	t.mu.Lock()
	defer t.mu.Unlock()
	now = t.clamp(now)
	var out [2]PathView
	for i, s := range t.paths {
		if s.heardAt.IsZero() {
			continue
		}
		out[i] = PathView{Up: s.live && now.Sub(s.at) <= t.dead, Heard: true, Ago: max(0, now.Sub(s.heardAt))}
	}
	return out
}
