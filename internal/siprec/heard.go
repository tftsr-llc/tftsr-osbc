// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// A recording server may take only some of the codecs it is offered (RFC 3264, section 6.1). The relay sends it the packets of the call as they are, whatever it
// took, and is asked now and then whether the call uses a codec that the server did not take.

// mediaSection is one media section of an SDP: the fields of its media line, the codecs of its lines, and everything else in it.
type mediaSection struct {
	m      []string
	names  map[string]string // of the formats that have an rtpmap
	codecs []string          // the rtpmap and fmtp lines
	rest   []string
}

func mediaSections(sdp string) (head []string, out []mediaSection) {
	for _, l := range sdpLines(sdp) {
		if strings.HasPrefix(l, "m=") {
			out = append(out, mediaSection{m: strings.Fields(l), names: map[string]string{}})
			continue
		}
		if len(out) == 0 {
			head = append(head, l)
			continue
		}
		s := &out[len(out)-1]
		if v, ok := strings.CutPrefix(l, "a=rtpmap:"); ok {
			pt, name, _ := strings.Cut(v, " ")
			s.names[pt] = strings.TrimSpace(name)
			s.codecs = append(s.codecs, l)
		} else if strings.HasPrefix(l, "a=fmtp:") {
			s.codecs = append(s.codecs, l)
		} else {
			s.rest = append(s.rest, l)
		}
	}
	return head, out
}

// name is the codec of a format, from its rtpmap or its fixed number.
func (s mediaSection) name(pt string) string {
	if n := s.names[pt]; n != "" {
		return n
	}
	if i := slices.IndexFunc(fixedCodecs, func(c codecLine) bool { return c.pt == pt }); i >= 0 {
		return fixedCodecs[i].name
	}
	return ""
}

// receives says whether the relay sends a stream anything, by its own lines or else by those of the session (head), as the relay reads them: it passes over sendrecv,
// so that a direction of the session counts beside one.
func (s mediaSection) receives(head []string) bool {
	for _, lines := range [][]string{s.rest, head} {
		if slices.Contains(lines, "a=recvonly") {
			return true
		}
		if slices.Contains(lines, "a=sendonly") || slices.Contains(lines, "a=inactive") {
			return false
		}
	}
	return true
}

// carries says whether the relay sends the offered stream in a way that the answer (with the lines of its session, head) can use. The relay offers the audio of a side
// with SRTP as SRTP, and decrypts it for an answer in the clear; what it offered in the clear it cannot send with keys, as the server was told none.
func (s mediaSection) carries(offer mediaSection, head []string) bool {
	has := func(key string) bool {
		return slices.ContainsFunc(slices.Concat(s.rest, head), func(l string) bool { return strings.HasPrefix(l, key) })
	}
	profile := func(m []string) string { return strings.TrimSuffix(m[2], "F") } // with feedback or without
	switch p := profile(s.m); {
	case has("a=fingerprint:"):
		return false // DTLS, whatever the name of the transport
	case p == "RTP/AVP":
		return !has("a=crypto:")
	default:
		return p == "RTP/SAVP" && p == profile(offer.m) && has("a=crypto:")
	}
}

// getsAudio says why an audio stream of the answer would get nothing it can use. The relay takes such an answer and says ok.
func (s mediaSection) getsAudio(offer mediaSection, head []string) error {
	if !s.carries(offer, head) {
		return fmt.Errorf("siprec: the recording server answers %s with %s, or with keys that were not asked for", offer.m[2], clean(s.m[2]))
	}
	if !s.receives(head) {
		return errors.New("siprec: the recording server does not receive a stream of the audio")
	}
	return nil
}

// wholeAnswer makes of the recording server's answer the one the relay is given, with every codec of the offer. The relay refuses an answer that lacks one (digits
// too) unless it is allowed to transcode; it only ever sends the packets of the call as they are, so what is in the answer changes nothing it does. An answer is an
// error when an audio stream takes no codec of the call or gets nothing (getsAudio), and when it declines a stream (port 0), video too: the relay refuses that. missed
// lists, for each audio stream, the codecs of the offer that the server did not take.
func wholeAnswer(offer, answer string) (whole string, missed [][]string, err error) {
	_, off := mediaSections(offer)
	head, ans := mediaSections(answer)
	if len(off) != len(ans) {
		return "", nil, fmt.Errorf("siprec: the answer has %d media sections, the offer %d", len(ans), len(off))
	}
	lines := head
	for i, a := range ans {
		o := off[i]
		if len(a.m) < 4 || len(o.m) < 4 || a.m[0] != o.m[0] {
			return "", nil, errors.New("siprec: a media section of the answer is not the one that was offered")
		}
		if a.m[1] == "0" && o.m[1] != "0" {
			return "", nil, fmt.Errorf("siprec: the recording server declines a stream (%s), and the media relay takes no such answer", strings.TrimPrefix(o.m[0], "m="))
		}
		if o.m[0] == "m=audio" {
			if err := a.getsAudio(o, head); err != nil {
				return "", nil, err
			}
			var not, does []string
			for _, pt := range o.m[3:] {
				name := o.name(pt)
				if notAudio(name) {
					continue
				}
				if slices.Contains(a.m[3:], pt) && (a.names[pt] == "" || name == "" || sameCodec(a.names[pt], name)) {
					does = append(does, name)
				} else {
					not = append(not, name)
				}
			}
			// a codec that was offered with two numbers and taken with one: the relay does not tell which is used
			not = slices.DeleteFunc(not, func(n string) bool {
				return slices.ContainsFunc(does, func(d string) bool { return sameCodec(d, n) })
			})
			missed = append(missed, not)
			if len(does) == 0 {
				return "", nil, errors.New("siprec: the recording server takes none of the codecs of the call")
			}
		}
		lines = append(lines, strings.Join(slices.Concat(a.m[:3], o.m[3:]), " "))
		lines = append(lines, a.rest...)
		lines = append(lines, o.codecs...)
	}
	return strings.Join(lines, "\r\n") + "\r\n", missed, nil
}

// Unheard gives the calls that use a codec which no recording server that has a copy took, with the codec. Only the calls where that can be are asked about. The
// relay names the codec it saw most of on a stream: a call that changes its codec is seen when it has used the new one for longer than the others.
func (s *Subscriber) Unheard(ctx context.Context) (map[string]string, error) {
	type standing struct {
		from   []string
		missed [][]string
	}
	calls := map[string][]standing{}
	s.mu.Lock()
	for _, st := range s.open {
		if st.stands {
			calls[st.callID] = append(calls[st.callID], standing{st.from, st.missed})
		}
	}
	s.mu.Unlock()
	out := map[string]string{}
	for id, copies := range calls {
		if slices.ContainsFunc(copies, func(c standing) bool {
			return !slices.ContainsFunc(c.missed, func(m []string) bool { return len(m) > 0 })
		}) {
			continue // a server took every codec
		}
		ses, err := s.look(ctx, id, copies[0].from)
		if errors.Is(err, ErrNoSession) {
			continue
		}
		if err != nil {
			return nil, err // the relay does not answer: nothing is known of the others either
		}
		var seen []string
		for _, tag := range copies[0].from {
			seen = append(seen, ses.audio[tag]...)
		}
		codec := ""
		for _, c := range copies {
			codec = ""
			if len(c.missed) == len(seen) {
				for i, n := range seen {
					if slices.ContainsFunc(c.missed[i], func(m string) bool { return sameCodec(m, n) }) {
						codec = n
					}
				}
			}
			if codec == "" {
				break // this server can play it
			}
		}
		if codec != "" {
			out[id] = codec
		}
	}
	return out, nil
}

// CheckHeard notes the recordings of calls that use a codec no recording server took (unheard: Subscriber.Unheard). They stand, and the packets are sent, and they
// count as calls that are not recorded. When it cannot be asked, what is known stays.
func (s *Service) CheckHeard(ctx context.Context, unheard func(context.Context) (map[string]string, error)) {
	codecs, err := unheard(ctx)
	if err != nil {
		return
	}
	var say []string
	s.mu.Lock()
	for id, e := range s.recs {
		codec := clean(codecs[id])
		if codec != "" && e.status.UnheardCodec == "" {
			say = append(say, fmt.Sprintf("the call %s uses the codec %s, which the recording server did not take: its recording may have no sound", id, codec))
		}
		e.status.UnheardCodec = codec
	}
	s.mu.Unlock()
	if s.Logf != nil {
		for _, m := range say {
			s.Logf("%s", m)
		}
	}
}
