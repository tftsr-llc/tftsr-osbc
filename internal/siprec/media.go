// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"fmt"
	"slices"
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

	mu   sync.Mutex
	inst string // names this run of the service in its tags
	open map[string]*copyState
	owed map[owedLeg]struct{} // legs that could not be taken away yet, or that the relay may still make (it did not answer in time)
}

type owedLeg struct{ callID, tag string }

// copyState is what is known of a copy between its request and its end.
type copyState struct {
	from  []string   // the tags of the call that are copied, one for each leg
	codec []legCodec // of each leg (create and connect)
	old   []string   // legs of an earlier run, or of the node that was active before: taken away when this copy stands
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
	// written is whether the relay wrote the session to the session database. It writes the sessions it makes; one it read from there starts as not written.
	written bool
	audio   map[string][]string // the codecs seen on the audio streams of each tag ("" for a stream with no packet yet)
	old     []string            // copies that this run of the service did not make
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

// audioOf is the codec the relay sees on an audio stream: "" when there was no audio yet. (Digits and comfort noise are not audio: they come beside a codec.)
func audioOf(media map[string]any) string {
	codec := str(media, "codec")
	name, _, _ := strings.Cut(strings.ToLower(codec), "/")
	if name == "telephone-event" || name == "cn" {
		return ""
	}
	if codec == "" {
		in, _ := media["ingress SSRCs"].([]any)
		for _, v := range in {
			s, _ := v.(map[string]any)
			if n, _ := s["packets"].(int64); n > 0 {
				return unnamed
			}
		}
	}
	return codec
}

// look asks the relay about the sides of a call that are to be recorded.
func (s *Subscriber) look(ctx context.Context, callID string, tags []string) (session, error) {
	out := session{audio: map[string][]string{}}
	mine := "-" + s.instance() + "-"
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
		if side == nil {
			continue
		}
		found = true
		medias, _ := side["medias"].([]any)
		for _, v := range medias {
			if md, _ := v.(map[string]any); str(md, "type") == "audio" {
				out.audio[tag] = append(out.audio[tag], audioOf(md))
			}
		}
		for _, name := range copiesOf(side) {
			if !strings.Contains(name, mine) && !slices.Contains(tags, name) && !slices.Contains(out.old, name) {
				out.old = append(out.old, name)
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
	st := &copyState{from: fromTags}
	if !s.Pair {
		return s.subscribePlain(ctx, callID, st)
	}
	ses, err := s.look(ctx, callID, fromTags)
	if err != nil {
		return Subscription{}, err
	}
	st.old = ses.old
	fresh := s.Fresh != nil && s.Fresh(callID)
	if fresh && ses.written {
		return s.subscribePlain(ctx, callID, st)
	}
	st.codec, err = s.codecsOf(ctx, callID, ses, fromTags)
	switch {
	case err == nil:
		return s.subscribeLegs(ctx, callID, st)
	case fresh && !errors.Is(err, ErrNoAudio):
		// it was set up here, and is not in the database because the other node is away: the relay knows its SDP
		return s.subscribePlain(ctx, callID, st)
	}
	return Subscription{}, err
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
	return Subscription{SDP: str(m, "sdp"), Tag: tag}, nil
}

// subscribeLegs makes a leg of our own for each side. Answer connects them to the call, when the recording server has answered.
func (s *Subscriber) subscribeLegs(ctx context.Context, callID string, st *copyState) (Subscription, error) {
	tag := s.newTag(legsOwn)
	if err := s.Ports.take(tag, portsOf(len(st.from))); err != nil {
		return Subscription{}, err
	}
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
	return Subscription{SDP: head + body, Tag: tag}, nil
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
	pts, maps := "", ""
	for _, c := range slices.Concat(codec.audio, codec.digits) {
		pts += " " + c.pt
		maps += "a=rtpmap:" + c.pt + " " + c.name + "\r\n"
		if c.fmtp != "" {
			maps += "a=fmtp:" + c.pt + " " + c.fmtp + "\r\n"
		}
	}
	return "m=audio " + port + " RTP/AVP" + pts + "\r\nc=IN " + addr + "\r\n" + maps + "a=sendonly\r\n" + rtcp, addr, nil
}

// Answer gives the relay the recording server's SDP, so it starts sending the media there.
func (s *Subscriber) Answer(ctx context.Context, callID, tag, sdp string) error {
	if callID == "" || tag == "" || sdp == "" {
		return errors.New("siprec: an answer needs the call id, the tag and the SDP")
	}
	s.mu.Lock()
	st := s.open[tag]
	s.mu.Unlock()
	if legs := legTags(tag); len(legs) > 1 {
		if err := s.answerLegs(ctx, callID, legs, st, sdp); err != nil {
			return err
		}
	} else if _, err := s.Client.Do(ctx, map[string]any{"command": "subscribe answer", "call-id": callID, "to-tag": tag, "sdp": sdp}); err != nil {
		return fmt.Errorf("siprec: subscribe answer: %w", err)
	}
	if st != nil {
		// what the node that was active before, or an earlier run of this service, still sends to a recording server ends now that this copy stands
		for _, old := range st.old {
			_ = s.drop(ctx, callID, old, false)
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
		if _, err := s.Client.Do(ctx, map[string]any{"command": "create answer", "call-id": callID, "from-tag": leg, "sdp": parts[i].sdp}); err != nil {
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
	delete(s.open, tag)
	s.mu.Unlock()
	legs := legTags(tag)
	s.Ports.split(tag, legs)
	var first error
	for _, leg := range legs {
		if err := s.drop(ctx, callID, leg, late); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// drop takes one leg away by its tag, and remembers one it could not take away, or that the relay may still make (late).
func (s *Subscriber) drop(ctx context.Context, callID, leg string, late bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	_, err := s.Client.Do(ctx, map[string]any{"command": "unsubscribe", "call-id": callID, "to-tag": leg})
	if reasonIs(err, "unknown call-id") || reasonIs(err, "to-tag not found") {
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
		s.owed = map[owedLeg]struct{}{}
	}
	s.owed[owedLeg{callID, leg}] = struct{}{}
	if err != nil {
		return fmt.Errorf("siprec: unsubscribe: %w", err)
	}
	return nil
}

// Flush takes away the legs that could not be taken away before. It stops at the first that cannot be: the relay does not answer.
func (s *Subscriber) Flush(ctx context.Context) {
	s.mu.Lock()
	todo := make([]owedLeg, 0, len(s.owed))
	for k := range s.owed {
		todo = append(todo, k)
	}
	s.mu.Unlock()
	for _, k := range todo {
		if ctx.Err() != nil || s.drop(ctx, k.callID, k.tag, false) != nil {
			return
		}
	}
}
