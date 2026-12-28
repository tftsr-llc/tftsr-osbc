// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// ErrMedia is returned when the media relay gave no copy of the call's media: another recording server would not change that.
var ErrMedia = errors.New("siprec: the media relay gave no copy of the call's media")

// ErrNoSession is returned for a call the media relay does not hold: the call has ended, or its media has.
var ErrNoSession = errors.New("siprec: the media relay holds no session for the call")

// ErrNoAudio is returned for a call taken over from the other node of a pair that has carried no audio since: there is nothing to record yet. A call that ended
// while its node was failing (its BYE was lost) stays so until its dialog ends.
var ErrNoAudio = errors.New("siprec: the call has carried no audio since this node took it over")

// errCannotTell is the ErrNoAudio of a first look at a side the relay names no codec of: a look lookApart later tells.
var errCannotTell = fmt.Errorf("%w (or it is too soon to tell)", ErrNoAudio)

// nothingToRecord says whether an error means that there is no audio to record now, as opposed to audio that is not recorded.
func nothingToRecord(err error) bool {
	return errors.Is(err, ErrNoSession) || errors.Is(err, ErrNoAudio)
}

// ofTheRelay says whether an error comes from the media relay, or from what recording may take of it: no recording server would change it.
func ofTheRelay(err error) bool {
	return nothingToRecord(err) || errors.Is(err, ErrMedia) || errors.Is(err, ErrPorts)
}

// Subscriber asks the media relay (RTPEngine) for a copy of the media of a call. The relay sends the copy to the recording server: nothing about the call's own
// media changes. There are two ways:
//
//   - "subscribe request" and "subscribe answer". The relay describes the copy from the SDP it was given for the call. A session that was restored from the
//     session database has no such SDP (docs/SIPREC.md, "After a takeover"): the relay then refuses the request, keeps the ports it opened for it, and forgets the
//     media protocol of the CALL as it does so. A call between an SRTP side and a plain one loses its encryption, and its audio, by that request. So it is not
//     sent for a session that may be a restored one.
//     An answer that takes only some of the codecs is completed first (wholeAnswer): the relay would refuse it.
//   - "create", "create answer" and "connect", for a session that may be a restored one: two legs of our own are made in the call, described by the codec the
//     relay sees on the call, and connected as listeners to its two sides. Nothing the call has is written.
//
// The tag of every leg is chosen here, and so known when the relay refuses or does not answer: whatever a try made is taken away by its tag, with "unsubscribe".
// "delete" is never used: with the tag of a leg it can end the whole call.
type Subscriber struct {
	Client *relay.Client
	// Pair is whether the node is one of a pair: only there are sessions restored.
	Pair bool
	// Fresh says that a call was set up on this node while it was active (Watcher.Fresh). Nil, or false, is a call that may have been taken over.
	Fresh func(callID string) bool
	// Codecs gives the codecs the signalling kept for a call, for one that may have been taken over. Nil, or an error, and only codecs with a fixed payload type are known.
	Codecs func(ctx context.Context, callID string) (CallCodecs, error)
	// Ports bounds what recording holds. Nil is no bound.
	Ports *PortBudget
	// Left says that this node of a pair is not the active one (any more). The calls are then the other node's, and nothing is asked of the relay here: what it wrote of
	// such a call to the session database would have the other node's relay read the call again, without the recording made there. The copies stay in the relay of
	// this node, which gets no audio, until it forgets the call; if the node takes the call back first, the next recording takes them away. Nil is never.
	Left func() bool
	// Since is since when this node has served the calls, zero when that is not known (Watcher.ActiveSince). Nil is always.
	Since func() time.Time
	// Logf writes to the journal. Nil writes nothing.
	Logf func(format string, args ...any)
	// now is time.Now; a test sets it.
	now func() time.Time

	mu    sync.Mutex
	looks int    // counts the looks for broken copies
	inst  string // names this run of the service in its tags
	open  map[string]*copyState
	// owed are the legs that could not be taken away yet, or that the relay may still make (it did not answer in time), with the sides of the call.
	owed map[owedLeg][]string
	// marks are the packet counts of the sides whose codec the relay did not name at the last look (hears).
	marks map[owedLeg]packetMark
	// noUptime is when it was last written that the relay does not say how long it runs.
	noUptime time.Time
}

// packetMark is the packets of a stream at the look that judged it, when that was, and what the look told (hears).
type packetMark struct {
	packets       int64
	at            time.Time
	audio, unsure bool
}

type owedLeg struct{ callID, tag string }

// copyState is what is known of a copy between its request and its end.
type copyState struct {
	from  []string   // the tags of the call that are copied, one for each leg
	codec []legCodec // of each leg (create and connect)
	old   []string   // legs of an earlier run, or of the node that was active before: taken away when this copy stands

	callID string
	offer  string     // what the recording server is offered
	stands bool       // the server answered and the relay took it
	missed [][]string // the codecs of each audio stream that the server did not take

	looked int           // when it was last looked at (Subscriber.Broken)
	counts []streamCount // what is compared with
}

var errLeft = fmt.Errorf("%w: this node is not the active one any more", ErrMedia)

// HasLeft is Left, or false. A node that has left forgets what it heard of the calls (hears): that says nothing when it takes them back.
func (s *Subscriber) HasLeft() bool {
	left := s.Left != nil && s.Left()
	if left {
		s.mu.Lock()
		s.marks = nil
		s.mu.Unlock()
	}
	return left
}

// Subscription is the relay's offer for a recording: the SDP to send the recording server, and the tag that names the subscription.
type Subscription struct {
	SDP string
	Tag string
}

// The tags of the copies: the prefix, the way it was made (legPlain or legsOwn), the run of the service that made it, and a random part.
const (
	tagPrefix = "osbcrec-"
	legPlain  = "s"
	legsOwn   = "c"
)

const cleanupTimeout = 3 * time.Second

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

func (s *Subscriber) instance() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inst == "" {
		s.inst = token(4)
	}
	return s.inst
}

func (s *Subscriber) newTag(way string) string {
	return tagPrefix + way + "-" + s.instance() + "-" + token(8)
}

// legTags are the relay's tags of a copy: the tag itself, or one for each leg.
func legTags(tag string) []string {
	if strings.HasPrefix(tag, tagPrefix+legsOwn+"-") {
		return []string{tag + "-1", tag + "-2"}
	}
	return []string{tag}
}

// session is what the relay says of a call.
type session struct {
	// written is whether the relay wrote the session to the session database. It writes the sessions it makes, and, when its node becomes active, those it loaded too.
	written bool
	// made is when the session was made, on whichever node that was (zero: the relay does not tell).
	made    time.Time
	audio   map[string][]string // the codecs seen on the audio streams of each tag ("" for a stream the relay names no codec of)
	copies  []string            // the legs of recordings there are
	unnamed map[string]int64    // the packets of each tag's audio streams that have no codec name
}

func reasonIs(err error, reason string) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), reason)
}

// side asks the relay about one side of a call. (Without a tag the answer has every leg there is or was, and may not fit a datagram.)
func (s *Subscriber) side(ctx context.Context, callID, tag string) (answer, side map[string]any, err error) {
	m, err := s.Client.Do(ctx, map[string]any{"command": "query", "call-id": callID, "from-tag": tag})
	if err != nil {
		return nil, nil, err
	}
	all, _ := m["tags"].(map[string]any)
	side, _ = all[tag].(map[string]any)
	return m, side, nil
}

// copiesOf lists the tags of the copies that a side of a call has.
func copiesOf(side map[string]any) []string {
	var out []string
	subs, _ := side["subscribers"].([]any)
	for _, v := range subs {
		l, _ := v.(map[string]any)
		if name := str(l, "tag"); str(l, "type") == "pub/sub" && strings.HasPrefix(name, tagPrefix) {
			out = append(out, name)
		}
	}
	return out
}

// unnamed is a codec the relay sees packets of and does not name.
const unnamed = "with no name"

const (
	// lookApart is the least time between two looks that a silence can be told from (the watcher looks again after it), and heardUnnamed the packets that are audio: less
	// than 2 s of audio with packets of 60 ms, and more than the RTCP on the same port in a minute.
	lookApart    = 2 * time.Second
	heardUnnamed = 25
	// maxMarks bounds the marks: those of calls that ended are never looked at again. All are forgotten then, which costs one more look for each call.
	maxMarks = 1 << 16
)

// audioOf is the codec the relay names on an audio stream: "" when it names none. (Digits and comfort noise are not audio: they come beside a codec.) The relay
// names none both when no packet came since it has the call and when it cannot name the codec of those that did.
func audioOf(media map[string]any) string {
	if codec := str(media, "codec"); !notAudio(codec) {
		return codec
	}
	return ""
}

// unnamedPackets are the packets of an audio stream the relay names no codec of: 0 when it names one, a codec of digits too. The count is restored with a call that
// is taken over.
func unnamedPackets(media map[string]any) int64 {
	if str(media, "codec") != "" {
		return 0
	}
	in, _ := audioPackets(map[string]any{"medias": []any{media}})
	if len(in) == 0 {
		return 0
	}
	return in[0]
}

// hears says whether audio with no name comes on a side: the packets of its stream grew since the look before. (The relay lists no sources, "ssrc-reporting =
// none", and a count alone may be that of before a takeover.) It does not know yet at the first look. A look too soon after another to tell anything new is told
// what that one was: the dial of each further recording server subscribes again moments later, and must get the same answer.
func (s *Subscriber) hears(callID, tag string, packets int64) (audio, unsure bool) {
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	key := owedLeg{callID, tag}
	s.mu.Lock()
	defer s.mu.Unlock()
	if packets == 0 {
		delete(s.marks, key)
		return false, false
	}
	before, ok := s.marks[key]
	grown := packets - before.packets
	switch {
	case !ok || grown < 0:
		unsure = true
	case grown >= heardUnnamed:
		audio = true
	case now.Sub(before.at) < lookApart:
		return before.audio, before.unsure // the mark stays
	}
	if s.marks == nil || len(s.marks) >= maxMarks {
		s.marks = map[owedLeg]packetMark{}
	}
	s.marks[key] = packetMark{packets, now, audio, unsure}
	return audio, unsure
}

// look asks the relay about the sides of a call that are to be recorded.
func (s *Subscriber) look(ctx context.Context, callID string, tags []string) (session, error) {
	out := session{audio: map[string][]string{}, unnamed: map[string]int64{}}
	found := false
	for _, tag := range tags {
		m, side, err := s.side(ctx, callID, tag)
		if reasonIs(err, "unknown call-id") {
			return out, ErrNoSession
		}
		if err != nil {
			return out, fmt.Errorf("%w: query: %w", ErrMedia, err)
		}
		if n, _ := m["last redis update"].(int64); n > 0 {
			out.written = true
		}
		if sec, _ := m["created"].(int64); sec > 0 {
			us, _ := m["created_us"].(int64)
			out.made = time.Unix(sec, us*1000)
		}
		if side == nil {
			continue
		}
		found = true
		medias, _ := side["medias"].([]any)
		for _, v := range medias {
			if md, _ := v.(map[string]any); str(md, "type") == "audio" {
				out.audio[tag] = append(out.audio[tag], audioOf(md))
				out.unnamed[tag] += unnamedPackets(md)
			}
		}
		for _, name := range copiesOf(side) {
			if !slices.Contains(tags, name) && !slices.Contains(out.copies, name) { // a party may choose a tag that looks like ours
				out.copies = append(out.copies, name)
			}
		}
	}
	if !found {
		return out, ErrNoSession
	}
	return out, nil
}

// Subscribe asks for the media of the given tags of a call (the caller's and the callee's, one stream each). When it fails nothing of the try is left.
func (s *Subscriber) Subscribe(ctx context.Context, callID string, fromTags []string) (Subscription, error) {
	if callID == "" || len(fromTags) == 0 {
		return Subscription{}, errors.New("siprec: a subscription needs the call id and the tags to copy")
	}
	if s.HasLeft() {
		return Subscription{}, errLeft
	}
	st := &copyState{from: fromTags}
	if !s.Pair {
		return s.subscribePlain(ctx, callID, st)
	}
	ses, err := s.look(ctx, callID, fromTags)
	if err != nil {
		return Subscription{}, err
	}
	st.old = s.unknown(ses.copies)
	fresh := s.Fresh != nil && s.Fresh(callID)
	if fresh && ses.written && s.madeHere(ctx, ses.made) {
		return s.subscribePlain(ctx, callID, st)
	}
	st.codec, err = s.codecsOf(ctx, callID, ses, fromTags)
	if err != nil {
		// not by the other way, whatever Fresh says: it may be wrong (a standby that lost the word about its role), and the session is one the relay did not make
		return Subscription{}, err
	}
	return s.subscribeLegs(ctx, callID, st)
}

// madeHere says whether the relay made a session itself: it is younger than the run of the relay, which loads its sessions when it starts, and than the time this node
// has served the calls (the margin is for the clock of the other node). What is not known is not made here.
func (s *Subscriber) madeHere(ctx context.Context, made time.Time) bool {
	if made.IsZero() {
		return false
	}
	if s.Since != nil {
		if since := s.Since(); since.IsZero() || !made.After(since.Add(relay.ProofMargin)) {
			return false
		}
	}
	ans, err := s.Client.Do(ctx, map[string]any{"command": "statistics"})
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	if err != nil {
		s.sayNoUptime(now, err.Error())
		return false
	}
	all, _ := ans["statistics"].(map[string]any)
	totals, _ := all["totalstatistics"].(map[string]any)
	up, ok := totals["uptime"].(int64)
	if !ok {
		v, perr := strconv.ParseInt(str(totals, "uptime"), 10, 64)
		up, ok = v, perr == nil
	}
	if !ok || up < 0 || up > int64(math.MaxInt64/time.Second) {
		s.sayNoUptime(now, "no usable uptime in its statistics")
		return false
	}
	return made.After(now.Add(-time.Duration(up) * time.Second))
}

// sayNoUptime writes, at most once a minute, that the relay does not say how long it runs: no session then counts as made by it, and none is asked for a subscription.
func (s *Subscriber) sayNoUptime(now time.Time, why string) {
	s.mu.Lock()
	say := s.Logf != nil && now.Sub(s.noUptime) >= time.Minute
	if say {
		s.noUptime = now
	}
	s.mu.Unlock()
	if say {
		s.Logf("siprec: the media relay does not tell how long it runs (%q): recorded calls are copied by their own legs", why)
	}
}

// unknown gives the copies of a call that are none of ours that stand or are being made: those of an earlier run of the service, of the node that was active before, and
// of the time before this node gave the call up.
func (s *Subscriber) unknown(copies []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ours := map[string]bool{}
	for tag := range s.open {
		for _, leg := range legTags(tag) {
			ours[leg] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(copies), func(name string) bool { return ours[name] })
}

// codecsOf finds what describes the audio of each side. A side that has sent nothing is described by the other: the two agreed on the codec. The packets of a side
// have the payload types that the other side declared.
func (s *Subscriber) codecsOf(ctx context.Context, callID string, ses session, tags []string) ([]legCodec, error) {
	if len(tags) != 2 {
		return nil, fmt.Errorf("%w: a call that was taken over has two sides, not %d", ErrMedia, len(tags))
	}
	names := make([]string, len(tags))
	for i, tag := range tags {
		if n := len(ses.audio[tag]); n != 1 {
			return nil, fmt.Errorf("%w: a side of a call that was taken over has %d audio streams, not one", ErrMedia, n)
		}
		names[i] = ses.audio[tag][0]
	}
	unsure := false
	for i, tag := range tags {
		audio, maybe := s.hears(callID, tag, ses.unnamed[tag])
		if audio {
			names[i] = unnamed
		}
		unsure = unsure || maybe
	}
	// a side that may have audio with no name is not described by the other before the next look has told
	if unsure && !slices.Contains(names, unnamed) {
		return nil, errCannotTell
	}
	if names[0] == "" && names[1] == "" {
		return nil, ErrNoAudio
	}
	var declared [2][]codecLine
	if s.Codecs != nil {
		if kept, err := s.Codecs(ctx, callID); err == nil { // without them a fixed payload type is still known
			declared = [2][]codecLine{parseCodecs(kept.Caller), parseCodecs(kept.Callee)}
		}
	}
	out := make([]legCodec, len(tags))
	for i, n := range names {
		if n == "" {
			n = names[1-i]
		}
		leg, ok := legOf(n, declared[1-i], declared[i])
		if !ok {
			return nil, fmt.Errorf("%w: the payload type of the codec %s is not known for a call that was taken over", ErrMedia, clean(n))
		}
		out[i] = leg
	}
	return out, nil
}

func (s *Subscriber) keep(tag string, st *copyState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = map[string]*copyState{}
	}
	s.open[tag] = st
}

func (s *Subscriber) subscribePlain(ctx context.Context, callID string, st *copyState) (Subscription, error) {
	tag := s.newTag(legPlain)
	if err := s.Ports.take(tag, portsOf(len(st.from))); err != nil {
		return Subscription{}, err
	}
	st.callID = callID
	s.keep(tag, st)
	tags := make([]any, len(st.from))
	for i, t := range st.from {
		tags[i] = t
	}
	m, err := s.Client.Do(ctx, map[string]any{"command": "subscribe request", "call-id": callID, "from-tags": tags, "to-tag": tag})
	if err == nil && (str(m, "sdp") == "" || str(m, "to-tag") != tag) {
		err = errors.New("the relay answered without an SDP or with another tag")
	}
	if err != nil {
		s.abandon(ctx, callID, tag, err)
		if reasonIs(err, "unknown call-id") {
			return Subscription{}, ErrNoSession
		}
		return Subscription{}, fmt.Errorf("%w: subscribe request: %w", ErrMedia, err)
	}
	s.Ports.set(tag, portsOf(strings.Count("\n"+str(m, "sdp"), "\nm=")))
	st.offer = str(m, "sdp")
	return Subscription{SDP: str(m, "sdp"), Tag: tag}, nil
}

// subscribeLegs makes a leg of our own for each side. Answer connects them to the call, when the recording server has answered.
func (s *Subscriber) subscribeLegs(ctx context.Context, callID string, st *copyState) (Subscription, error) {
	tag := s.newTag(legsOwn)
	if err := s.Ports.take(tag, portsOf(len(st.from))); err != nil {
		return Subscription{}, err
	}
	st.callID = callID
	s.keep(tag, st)
	head, body := "", ""
	for i, leg := range legTags(tag) {
		name, _, _ := strings.Cut(st.codec[i].name, "/")
		m, err := s.Client.Do(ctx, map[string]any{"command": "create", "call-id": callID, "from-tag": leg, "transport-protocol": "RTP/AVP", "ICE": "remove", "DTLS": "off", "SDES": "off",
			"rtcp-mux": []any{"demux"}, "media": []any{map[string]any{"type": "audio", "codec": []any{name}}}})
		section, addr := "", ""
		if err == nil {
			section, addr, err = legSection(str(m, "sdp"), st.codec[i])
		}
		if err != nil {
			s.abandon(ctx, callID, tag, err)
			return Subscription{}, fmt.Errorf("%w: create: %w", ErrMedia, err)
		}
		if head == "" {
			head = fmt.Sprintf("v=0\r\no=- %d 1 IN %s\r\ns=-\r\nt=0 0\r\n", time.Now().Unix(), addr)
		}
		body += section
	}
	if s.gone(ctx, callID, st.from) {
		_ = s.remove(ctx, callID, tag, false)
		return Subscription{}, ErrNoSession
	}
	st.offer = head + body
	return Subscription{SDP: st.offer, Tag: tag}, nil
}

// gone says whether the relay holds a session of that name with none of the sides in it: the call has ended, and the session is one that a leg of ours made
// ("create" makes a session where there is none).
func (s *Subscriber) gone(ctx context.Context, callID string, sides []string) bool {
	for _, tag := range sides {
		if _, side, err := s.side(ctx, callID, tag); err != nil || side != nil {
			return false
		}
	}
	return len(sides) > 0
}

func sdpLines(sdp string) []string {
	return strings.Split(strings.TrimRight(strings.ReplaceAll(sdp, "\r\n", "\n"), "\n"), "\n")
}

// legSection makes a media section of the recording's offer from the relay's SDP of a leg: its port and address, the codec of the call, and one direction.
func legSection(sdp string, codec legCodec) (section, addr string, err error) {
	port, rtcp := "", ""
	for _, l := range sdpLines(sdp) {
		switch {
		case strings.HasPrefix(l, "m="):
			f := strings.Fields(l)
			if port != "" || len(f) < 4 || f[0] != "m=audio" || f[1] == "0" || f[2] != "RTP/AVP" {
				return "", "", errors.New("the relay's description of a leg is not one audio stream")
			}
			port = f[1]
		case strings.HasPrefix(l, "c=IN "):
			addr = strings.TrimPrefix(l, "c=IN ")
		case strings.HasPrefix(l, "a=rtcp:"):
			rtcp = l + "\r\n"
		}
	}
	if port == "" || addr == "" {
		return "", "", errors.New("the relay's description of a leg has no port or no address")
	}
	pts, attrs := "", ""
	for _, c := range slices.Concat(codec.audio, codec.others) {
		pts += " " + c.pt
		attrs += "a=rtpmap:" + c.pt + " " + c.name + "\r\n"
		if c.fmtp != "" {
			attrs += "a=fmtp:" + c.pt + " " + c.fmtp + "\r\n"
		}
	}
	return "m=audio " + port + " RTP/AVP" + pts + "\r\nc=IN " + addr + "\r\n" + attrs + "a=sendonly\r\n" + rtcp, addr, nil
}

// fixedAddress has the relay send a copy only where the recording server's SDP says. Without it the relay sends to whoever sent the last packet to the leg: any
// stranger would get the audio in the clear, and the recording server none. A recording server behind a NAT that changes its addresses gets nothing (docs/SIPREC.md).
var fixedAddress = []any{"asymmetric"}

// Answer gives the relay the recording server's SDP, so it starts sending the media there.
func (s *Subscriber) Answer(ctx context.Context, callID, tag, sdp string) error {
	if callID == "" || tag == "" || sdp == "" {
		return errors.New("siprec: an answer needs the call id, the tag and the SDP")
	}
	if s.HasLeft() {
		return errLeft
	}
	s.mu.Lock()
	st := s.open[tag]
	s.mu.Unlock()
	whole, missed := sdp, [][]string(nil)
	if st != nil {
		var err error
		if whole, missed, err = wholeAnswer(st.offer, sdp); err != nil {
			return err
		}
	}
	if legs := legTags(tag); len(legs) > 1 {
		if err := s.answerLegs(ctx, callID, legs, st, sdp); err != nil {
			return err
		}
	} else if _, err := s.Client.Do(ctx, map[string]any{"command": "subscribe answer", "call-id": callID, "to-tag": tag, "sdp": whole, "flags": fixedAddress}); err != nil {
		return fmt.Errorf("siprec: subscribe answer: %w", err)
	}
	if st != nil {
		s.mu.Lock()
		st.stands, st.missed = true, missed
		s.mu.Unlock()
		// what the node that was active before, or an earlier run of this service, still sends to a recording server ends now that this copy stands
		for _, old := range st.old {
			_ = s.drop(ctx, callID, old, nil, false)
		}
	}
	return nil
}

func (s *Subscriber) answerLegs(ctx context.Context, callID string, legs []string, st *copyState, sdp string) error {
	if st == nil {
		return errors.New("siprec: the copy to be answered is not known")
	}
	parts, err := splitSDP(sdp, len(legs))
	if err != nil {
		return err
	}
	for i, p := range parts {
		// the call's packets are sent as they are: a server that does not take the codec would record nothing
		f := strings.Fields(p.mline)
		if len(f) < 4 || f[1] == "0" || !slices.ContainsFunc(st.codec[i].audio, func(c codecLine) bool { return slices.Contains(f[3:], c.pt) }) {
			return fmt.Errorf("siprec: the recording server does not take the codec %s of the call", st.codec[i].name)
		}
	}
	for i, leg := range legs {
		if _, err := s.Client.Do(ctx, map[string]any{"command": "create answer", "call-id": callID, "from-tag": leg, "sdp": parts[i].sdp, "flags": fixedAddress}); err != nil {
			return fmt.Errorf("siprec: create answer: %w", err)
		}
	}
	for i, leg := range legs {
		if _, err := s.Client.Do(ctx, map[string]any{"command": "connect", "call-id": callID, "from-tags": []any{st.from[i]}, "to-tag": leg, "flags": []any{"directional"}}); err != nil {
			return fmt.Errorf("siprec: connect: %w", err)
		}
		// "connect" says ok also when it found nothing to connect
		_, side, err := s.side(ctx, callID, st.from[i])
		if err != nil {
			return fmt.Errorf("siprec: the copy could not be checked: %w", err)
		}
		if !slices.Contains(copiesOf(side), leg) {
			return errors.New("siprec: the relay did not connect the copy to the call")
		}
	}
	return nil
}

type sdpPart struct{ mline, sdp string }

// splitSDP makes of an SDP with n media sections n SDPs with one, each with the lines of the session.
func splitSDP(sdp string, n int) ([]sdpPart, error) {
	head := ""
	var parts []sdpPart
	for _, l := range sdpLines(sdp) {
		if strings.HasPrefix(l, "m=") {
			parts = append(parts, sdpPart{mline: l, sdp: head})
		}
		if len(parts) == 0 {
			head += l + "\r\n"
			continue
		}
		parts[len(parts)-1].sdp += l + "\r\n"
	}
	if len(parts) != n {
		return nil, fmt.Errorf("siprec: the answer has %d media sections, not %d", len(parts), n)
	}
	return parts, nil
}

// abandon takes away what a failed try made. The relay may refuse a request and keep the ports it opened for it, and a request it did not answer in time it may
// still carry out.
func (s *Subscriber) abandon(ctx context.Context, callID, tag string, cause error) {
	_ = s.remove(ctx, callID, tag, !reasonIs(cause, "refused the command"))
}

// Unsubscribe stops the copy and frees its ports. What cannot be done now is done by Flush.
func (s *Subscriber) Unsubscribe(ctx context.Context, callID, tag string) error {
	if callID == "" || tag == "" {
		return errors.New("siprec: an unsubscribe needs the call id and the tag")
	}
	return s.remove(ctx, callID, tag, false)
}

func (s *Subscriber) remove(ctx context.Context, callID, tag string, late bool) error {
	s.mu.Lock()
	var sides []string
	if st := s.open[tag]; st != nil {
		sides = st.from
	}
	delete(s.open, tag)
	s.mu.Unlock()
	legs := legTags(tag)
	s.Ports.split(tag, legs)
	var first error
	for _, leg := range legs {
		if err := s.drop(ctx, callID, leg, sides, late); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// errNoAnswer is a leg that may still be there because the relay did not answer, not because it refused.
var errNoAnswer = errors.New("the media relay did not answer")

// drop takes one leg away by its tag, and remembers one it could not take away, or that the relay may still make (late).
func (s *Subscriber) drop(ctx context.Context, callID, leg string, sides []string, late bool) error {
	if s.HasLeft() {
		s.mu.Lock()
		delete(s.owed, owedLeg{callID, leg})
		s.mu.Unlock()
		s.Ports.free(leg)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	cmd := map[string]any{"command": "unsubscribe", "call-id": callID, "to-tag": leg}
	if strings.HasPrefix(leg, tagPrefix+legsOwn+"-") && s.gone(ctx, callID, sides) {
		// a session that only our legs are in: "unsubscribe" would leave it there for ever. If a call of that name begins at this moment, the relay takes only the
		// leg away from it, or finds no such leg.
		cmd = map[string]any{"command": "delete", "call-id": callID, "from-tag": leg, "delete-delay": 0}
	}
	_, err := s.Client.Do(ctx, cmd)
	if reasonIs(err, "unknown call-id") || reasonIs(err, "to-tag not found") || reasonIs(err, "call-id not found") {
		err = nil // it is gone, or was never made
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && !late {
		delete(s.owed, owedLeg{callID, leg})
		s.Ports.free(leg)
		return nil
	}
	if s.owed == nil {
		s.owed = map[owedLeg][]string{}
	}
	s.owed[owedLeg{callID, leg}] = sides
	switch {
	case err == nil:
		return nil
	case !reasonIs(err, "refused the command"):
		return fmt.Errorf("siprec: unsubscribe: %w: %w", errNoAnswer, err)
	}
	return fmt.Errorf("siprec: unsubscribe: %w", err)
}

// maxSilent is how many legs in a row Flush asks for without an answer before it leaves the rest for the next time: each costs the relay's whole time limit.
const maxSilent = 3

// Flush takes away the legs that could not be taken away before. One that cannot be does not hold up the others.
func (s *Subscriber) Flush(ctx context.Context) {
	s.mu.Lock()
	todo := maps.Clone(s.owed)
	s.mu.Unlock()
	silent := 0
	for k, sides := range todo {
		if ctx.Err() != nil || silent >= maxSilent {
			return
		}
		if errors.Is(s.drop(ctx, k.callID, k.tag, sides, false), errNoAnswer) {
			silent++
		} else {
			silent = 0
		}
	}
}

// EndCopies takes away every copy a recording made of the call's media, also those of an earlier run of the service and of the node that was active before, and
// says how many there were.
func (s *Subscriber) EndCopies(ctx context.Context, callID string, tags []string) (int, error) {
	if s.HasLeft() {
		return 0, nil
	}
	ses, err := s.look(ctx, callID, tags)
	if errors.Is(err, ErrNoSession) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	for _, leg := range ses.copies {
		if e := s.drop(ctx, callID, leg, nil, false); e != nil && err == nil {
			err = e
		}
	}
	return len(ses.copies), err
}
