// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// benc writes a value as the relay's protocol does.
func benc(v any) string {
	switch x := v.(type) {
	case string:
		return fmt.Sprintf("%d:%s", len(x), x)
	case int:
		return fmt.Sprintf("i%de", x)
	case []any:
		s := "l"
		for _, e := range x {
			s += benc(e)
		}
		return s + "e"
	case map[string]any:
		var keys []string
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		s := "d"
		for _, k := range keys {
			s += benc(k) + benc(x[k])
		}
		return s + "e"
	}
	panic(fmt.Sprintf("%T", v))
}

type m = map[string]any

func refusal(why string) string { return benc(m{"result": "error", "error-reason": why}) }

// sideOf is a side of a call in the relay's answer to a query.
func sideOf(codec string, subscribers ...string) m {
	md := m{"index": 1, "type": "audio", "protocol": "RTP/AVP"}
	if codec != "" {
		md["codec"] = codec
	}
	var subs []any
	for _, s := range subscribers {
		subs = append(subs, m{"tag": s, "type": "pub/sub"})
	}
	return m{"tag": "x", "medias": []any{md}, "subscribers": append(subs, m{"tag": "other", "type": "offer/answer"})}
}

// sessionMade is when the sessions of queryOf were made.
const sessionMade = 950

// runsFor is the relay's answer to "statistics": since how many seconds it runs. The relay gives the number as a string.
func runsFor(seconds int) string {
	return benc(m{"result": "ok", "statistics": m{"totalstatistics": m{"uptime": strconv.Itoa(seconds)}}})
}

func queryOf(written int, ft, tt m) string {
	return benc(m{"result": "ok", "created": sessionMade, "created_us": 0, "last redis update": written, "tags": m{"ft": ft, "tt": tt}})
}

func (n *ng) set(cmd, answer string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rep[cmd] = answer
}

// commands lists the commands the relay was sent, each with the tag it names as the leg.
func (n *ng) commands() []string {
	var out []string
	for _, r := range n.requests() {
		for _, c := range []string{"query", "subscribe request", "subscribe answer", "create answer", "create", "connect", "unsubscribe", "delete"} {
			if strings.Contains(r, benc("command")+benc(c)) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

func count(list []string, v string) int {
	n := 0
	for _, x := range list {
		if x == v {
			n++
		}
	}
	return n
}

const plainOffer = "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 20000 RTP/AVP 0\r\nm=audio 20002 RTP/AVP 0\r\n"

// A subscription the relay refuses may have opened ports: the leg, whose tag was chosen here, is taken away, and nothing else is touched.
func TestARefusedSubscriptionIsTakenAwayByItsTag(t *testing.T) {
	n := newNG(t, map[string]string{"subscribe request": refusal("Failed to create SDP: Unknown media protocol"), "unsubscribe": "d6:result2:oke"})
	b := &PortBudget{Total: 1000}
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Ports: b}
	if _, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"}); !errors.Is(err, ErrMedia) {
		t.Fatal(err)
	}
	got := n.requests()
	if !slices.Equal(n.commands(), []string{"subscribe request", "unsubscribe"}) {
		t.Fatalf("%v", got)
	}
	a, c := legTagIn.FindStringSubmatch(got[0]), legTagIn.FindStringSubmatch(got[1])
	if a == nil || c == nil || a[2] != c[2] {
		t.Fatalf("the leg taken away is not the one that was asked for: %v", got)
	}
	if b.Held() != 0 {
		t.Fatalf("%d ports counted as held", b.Held())
	}
}

// A relay that does not answer may still carry the request out: the leg is taken away again later, and its ports count until then.
func TestALegOfARequestThatGotNoAnswerIsTakenAwayLater(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	b := &PortBudget{Total: 1000}
	s := &Subscriber{Client: &relay.Client{Addr: pc.LocalAddr().String(), Timeout: 50 * time.Millisecond}, Ports: b}
	if _, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"}); err == nil {
		t.Fatal("no answer is a success")
	}
	if len(s.owed) != 1 || b.Held() != 4 {
		t.Fatalf("%d legs owed, %d ports held", len(s.owed), b.Held())
	}
	_ = pc.Close()
	n := newNG(t, map[string]string{"unsubscribe": refusal("To-tag not found")})
	s.Client = &relay.Client{Addr: n.addr}
	s.Flush(context.Background())
	if !slices.Equal(n.commands(), []string{"unsubscribe"}) || len(s.owed) != 0 || b.Held() != 0 {
		t.Fatalf("%v, %d legs owed, %d ports held", n.commands(), len(s.owed), b.Held())
	}
	s.Flush(context.Background())
	if len(n.requests()) != 1 {
		t.Fatal("a leg that is gone is taken away again")
	}
}

// On a pair the subscription is asked for only where the session was surely made by this relay: elsewhere the request harms the call.
func TestASubscriptionIsAskedForOnlyWhereTheSessionIsThisRelays(t *testing.T) {
	speaking, silent, opus := sideOf("PCMU/8000"), sideOf(""), sideOf("opus/48000/2")
	for name, c := range map[string]struct {
		pair, fresh bool
		written     int
		side, other m      // other: the other side, when it is not the same
		want        string // the first command that makes something
		err         error
	}{
		"a single SBC":                            {want: "subscribe request"},
		"set up here":                             {pair: true, fresh: true, written: 5, side: silent, want: "subscribe request"},
		"taken over":                              {pair: true, side: speaking, want: "create"},
		"taken over, and written since":           {pair: true, written: 5, side: speaking, want: "create"},
		"taken over though the list says ours":    {pair: true, fresh: true, side: speaking, want: "create"},
		"taken over and silent":                   {pair: true, side: silent, err: ErrNoAudio},
		"silent, not surely ours":                 {pair: true, fresh: true, side: silent, err: ErrNoAudio},
		"taken over, a codec with no fixed type":  {pair: true, side: opus, err: ErrMedia},
		"the list says ours, no codec is known":   {pair: true, fresh: true, side: opus, err: ErrMedia},
		"taken over, one side sends only digits":  {pair: true, side: sideOf("telephone-event/8000"), other: speaking, want: "create"},
		"taken over, only digits so far":          {pair: true, side: sideOf("telephone-event/8000"), err: ErrNoAudio},
		"taken over, two audio streams of a side": {pair: true, side: m{"medias": []any{m{"type": "audio", "codec": "PCMU/8000"}, m{"type": "audio"}}}, err: ErrMedia},
	} {
		if c.other == nil {
			c.other = c.side
		}
		n := newNG(t, map[string]string{"query": queryOf(c.written, c.side, c.other), "statistics": runsFor(100), "unsubscribe": "d6:result2:oke",
			"subscribe request": benc(m{"result": "ok", "sdp": plainOffer, "to-tag": "sub"}),
			"create":            benc(m{"result": "ok", "sdp": "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 20000 RTP/AVP 0\r\na=sendrecv\r\na=rtcp:20001\r\n"})})
		s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: c.pair, Fresh: func(string) bool { return c.fresh }, now: func() time.Time { return time.Unix(1000, 0) }}
		_, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"})
		var made []string
		for _, x := range n.commands() {
			if x != "query" {
				made = append(made, x)
			}
		}
		switch {
		case c.err != nil:
			if !errors.Is(err, c.err) || len(made) != 0 {
				t.Errorf("%s: %v, and the relay was sent %v", name, err, made)
			}
		case err != nil || len(made) == 0 || made[0] != c.want:
			t.Errorf("%s: %v, and the relay was sent %v", name, err, made)
		}
	}
}

func TestACallTheRelayDoesNotHoldHasNoSession(t *testing.T) {
	for _, pair := range []bool{false, true} {
		n := newNG(t, map[string]string{"query": refusal("Unknown call-id"), "subscribe request": refusal("Unknown call-ID"), "unsubscribe": refusal("Unknown call-ID")})
		s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: pair}
		if _, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"}); !errors.Is(err, ErrNoSession) {
			t.Errorf("pair %v: %v", pair, err)
		}
		if count(n.commands(), "create") != 0 || len(s.owed) != 0 {
			t.Errorf("pair %v: %v (a create makes a call that is not there)", pair, n.commands())
		}
	}
}

// The whole way for a call that was taken over: what the recording server is offered, what the relay is told, in which order, and the old copy last.
func TestACallTakenOverIsCopiedByLegsOfOurOwn(t *testing.T) {
	old := "osbcrec-c-00000000-0011223344556677-1"
	n := newNG(t, map[string]string{"query": queryOf(0, sideOf("PCMA/8000", old), sideOf("")), "unsubscribe": "d6:result2:oke", "create answer": "d6:result2:oke", "connect": "d6:result2:oke",
		"create": benc(m{"result": "ok", "sdp": "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 20000 RTP/AVP 8\r\na=sendrecv\r\na=rtcp:20001\r\n"})})
	b := &PortBudget{Total: 1000}
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: true, Ports: b}
	sub, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"})
	if err != nil {
		t.Fatal(err)
	}
	section := "m=audio 20000 RTP/AVP 8\r\nc=IN IP4 192.0.2.1\r\na=rtpmap:8 PCMA/8000\r\na=sendonly\r\na=rtcp:20001\r\n"
	if !strings.HasPrefix(sub.SDP, "v=0\r\no=- ") || !strings.HasSuffix(sub.SDP, "\r\ns=-\r\nt=0 0\r\n"+section+section) {
		t.Fatalf("offered\n%s", sub.SDP)
	}
	if !slices.Equal(n.commands(), []string{"query", "query", "create", "create", "query"}) || b.Held() != 4 {
		t.Fatalf("%v, %d ports", n.commands(), b.Held())
	}
	answer := "v=0\r\nc=IN IP4 192.0.2.9\r\nm=audio 30000 RTP/AVP 8\r\na=recvonly\r\nm=audio 30002 RTP/AVP 8\r\na=recvonly\r\n"

	// a server that does not take the codec: nothing is connected
	if err := s.Answer(context.Background(), "c", sub.Tag, strings.ReplaceAll(answer, "RTP/AVP 8", "RTP/AVP 0")); err == nil || len(n.commands()) != 5 {
		t.Fatalf("%v %v", err, n.commands())
	}
	// "ok" for a connection the relay did not make
	if err := s.Answer(context.Background(), "c", sub.Tag, answer); err == nil || strings.Contains(strings.Join(n.requests(), ""), benc("unsubscribe")) {
		t.Fatalf("a copy that is not connected is taken for one: %v", err)
	}
	at := len(n.requests())
	n.set("query", queryOf(0, sideOf("PCMA/8000", old, sub.Tag+"-1"), sideOf("", sub.Tag+"-2")))
	if err := s.Answer(context.Background(), "c", sub.Tag, answer); err != nil {
		t.Fatal(err)
	}
	if got := n.commands()[at:]; !slices.Equal(got, []string{"create answer", "create answer", "connect", "query", "connect", "query", "unsubscribe"}) {
		t.Fatalf("%v", got)
	}
	reqs := n.requests()[at:]
	if !strings.Contains(reqs[0], "m=audio 30000") || strings.Contains(reqs[0], "m=audio 30002") || !strings.Contains(reqs[1], "m=audio 30002") || !strings.Contains(reqs[1], "c=IN IP4 192.0.2.9") {
		t.Fatalf("the answer was not split: %q", reqs[:2])
	}
	if !strings.Contains(reqs[0], benc("flags")+benc([]any{"asymmetric"})) || !strings.Contains(reqs[1], benc("asymmetric")) {
		t.Fatalf("the relay is not told to keep to the address of the answer: %q", reqs[:2])
	}
	if !strings.Contains(reqs[2], benc("directional")) || !strings.Contains(reqs[2], benc("from-tags")+benc([]any{"ft"})) || !strings.Contains(reqs[4], benc("from-tags")+benc([]any{"tt"})) {
		t.Fatalf("connected as %q", reqs[2:5])
	}
	if !strings.Contains(reqs[6], benc("to-tag")+benc(old)) {
		t.Fatalf("the old copy was not taken away: %q", reqs[6])
	}
	if err := s.Unsubscribe(context.Background(), "c", sub.Tag); err != nil || b.Held() != 0 || count(n.commands(), "unsubscribe") != 3 || count(n.commands(), "delete") != 0 {
		t.Fatalf("%v, %d ports, %v", err, b.Held(), n.commands())
	}
}

// The second leg cannot be made: the first goes too.
func TestALegThatCannotBeMadeTakesTheOtherWithIt(t *testing.T) {
	n := newNG(t, map[string]string{"query": queryOf(0, sideOf("PCMU/8000"), sideOf("PCMU/8000")), "unsubscribe": "d6:result2:oke", "create": refusal("Ran out of ports")})
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: true, Ports: &PortBudget{Total: 1000}}
	if _, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"}); !errors.Is(err, ErrMedia) {
		t.Fatal(err)
	}
	if count(n.commands(), "unsubscribe") != 2 || s.Ports.Held() != 0 {
		t.Fatalf("%v, %d ports", n.commands(), s.Ports.Held())
	}
}

// Copies that are not to be taken for those of the other node: a leg of this run, a party of the call whose tag looks like a leg, a subscriber that is not a copy,
// and a copy that recording did not make.
func TestOnlyTheCopiesOfAnotherRunAreTakenAway(t *testing.T) {
	const old, party = "osbcrec-s-00000000-0011223344556677", "osbcrec-c-00000000-0011223344556677-1"
	n := newNG(t, map[string]string{"unsubscribe": "d6:result2:oke", "create answer": "d6:result2:oke", "connect": "d6:result2:oke",
		"create": benc(m{"result": "ok", "sdp": "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 20000 RTP/AVP 0\r\na=rtcp:20001\r\n"})})
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: true}
	mine := s.newTag(legPlain)
	s.keep(mine, &copyState{callID: "c"})
	set := func(more ...string) {
		side := sideOf("PCMU/8000", append(more, old, mine, party, "someone-else")...)
		side["subscribers"] = append(side["subscribers"].([]any), m{"tag": "osbcrec-s-11111111-0011223344556677", "type": "offer/answer"})
		n.set("query", benc(m{"result": "ok", "tags": m{party: side, "tt": side}}))
	}
	set()
	sub, err := s.Subscribe(context.Background(), "c", []string{party, "tt"})
	if err != nil {
		t.Fatal(err)
	}
	set(sub.Tag+"-1", sub.Tag+"-2")
	if err := s.Answer(context.Background(), "c", sub.Tag, "v=0\r\nc=IN IP4 192.0.2.9\r\nm=audio 30000 RTP/AVP 0\r\nm=audio 30002 RTP/AVP 0\r\n"); err != nil {
		t.Fatal(err)
	}
	gone := func() (out []string) {
		for _, r := range n.requests() {
			if strings.Contains(r, benc("unsubscribe")) {
				out = append(out, legTagIn.FindStringSubmatch(r)[2])
			}
		}
		return out
	}
	if got := gone(); !slices.Equal(got, []string{old}) {
		t.Fatalf("taken away: %v, want only %s", got, old)
	}
	// an administrator's end takes every copy, this run's too, and still no party
	k, err := s.EndCopies(context.Background(), "c", []string{party, "tt"})
	if got := gone()[1:]; err != nil || k != 4 || slices.Contains(got, party) || len(got) != 4 {
		t.Fatalf("%d copies, %v: %v", k, err, got)
	}
}

// What was asked for and got no answer may still be made: it is not free when the relay says there is no such leg, only when Flush has asked again.
func TestALegThatMayStillBeMadeIsAskedForAgain(t *testing.T) {
	n := newNG(t, map[string]string{"unsubscribe": refusal("To-tag not found")})
	b := &PortBudget{Total: 1000}
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Ports: b}
	tag := s.newTag(legPlain)
	_ = b.take(tag, 4)
	s.abandon(context.Background(), "c", tag, errors.New("relay: no answer from the relay: timeout"))
	if len(s.owed) != 1 || b.Held() != 4 {
		t.Fatalf("%d legs owed, %d ports held", len(s.owed), b.Held())
	}
	s.Flush(context.Background())
	if len(s.owed) != 0 || b.Held() != 0 {
		t.Fatalf("after Flush: %d legs owed, %d ports held", len(s.owed), b.Held())
	}
	_ = b.take(tag, 4)
	s.abandon(context.Background(), "c", tag, errors.New("relay: the relay refused the command: no"))
	if len(s.owed) != 0 || b.Held() != 0 {
		t.Fatalf("a request that was refused is not made later: %d legs owed, %d ports held", len(s.owed), b.Held())
	}
}

// One leg that the relay will not take away does not hold up the others; a relay that does not answer is not asked for each.
func TestFlushGoesOnAfterALegItCannotTakeAway(t *testing.T) {
	owed := func() map[owedLeg][]string {
		out := map[owedLeg][]string{}
		for i := 0; i < 10; i++ {
			out[owedLeg{"c", fmt.Sprintf("osbcrec-s-00000000-%016d", i)}] = nil
		}
		return out
	}
	n := newNG(t, map[string]string{"unsubscribe": refusal("Something else")})
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}, owed: owed()}
	s.Flush(context.Background())
	if got := len(n.requests()); got != 10 || len(s.owed) != 10 {
		t.Fatalf("%d of 10 legs asked for, %d owed", got, len(s.owed))
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	s = &Subscriber{Client: &relay.Client{Addr: pc.LocalAddr().String(), Timeout: 20 * time.Millisecond}, owed: owed()}
	start := time.Now()
	s.Flush(context.Background())
	if d := time.Since(start); d > time.Second || len(s.owed) != 10 {
		t.Fatalf("a relay that does not answer took %v, %d owed", d, len(s.owed))
	}
}

// quietSide is a side whose codec the relay does not name, as a relay with "ssrc-reporting = none" answers: no list of sources, only the packets of the stream. They
// are restored with the call, so a count says nothing by itself.
func quietSide(packets int) m {
	return m{"medias": []any{m{"type": "audio", "protocol": "RTP/AVP", "ingress SSRCs": []any{},
		"streams": []any{m{"stats": m{"packets": packets, "bytes": packets * 100}}, m{"stats": m{"packets": 7}}}}}}
}

// A codec the relay cannot name is told from silence by the packets that came between two looks.
func TestACodecWithNoNameIsNotTakenForSilence(t *testing.T) {
	named := sideOf("PCMU/8000")
	type step struct {
		after     time.Duration // since the look before
		one, two  m
		recorded  bool
		wantError error
	}
	later := 2 * time.Second
	for name, steps := range map[string][]step{
		"packets come":             {{one: quietSide(900), two: quietSide(900), wantError: ErrNoAudio}, {after: later, one: quietSide(1000), two: quietSide(1000), wantError: ErrMedia}, {one: quietSide(1000), two: quietSide(1000), wantError: ErrMedia}},
		"long packets, 60 ms each": {{one: named, two: quietSide(900), wantError: ErrNoAudio}, {after: later, one: named, two: quietSide(933), wantError: ErrMedia}},
		"only the count of before the takeover": {{one: quietSide(900), two: quietSide(900), wantError: ErrNoAudio},
			{after: later, one: quietSide(900), two: quietSide(900), wantError: ErrNoAudio}},
		"a few packets are no audio": {{one: quietSide(900), two: quietSide(900), wantError: ErrNoAudio}, {after: time.Minute, one: quietSide(912), two: quietSide(900), wantError: ErrNoAudio}},
		"one side has no name":       {{one: named, two: quietSide(900), wantError: ErrNoAudio}, {after: later, one: named, two: quietSide(1000), wantError: ErrMedia}},
		"one side is quiet":          {{one: named, two: quietSide(900), wantError: ErrNoAudio}, {after: later, one: named, two: quietSide(900), recorded: true}},
		// the dial of a further server subscribes again at once: it gets the same answer
		"asked again at once": {{one: named, two: quietSide(900), wantError: ErrNoAudio}, {after: later, one: named, two: quietSide(900), recorded: true},
			{one: named, two: quietSide(900), recorded: true}, {after: time.Second, one: named, two: quietSide(901), recorded: true}},
		"a side that never sent": {{one: named, two: quietSide(0), recorded: true}},
		"looks too close to tell": {{one: named, two: quietSide(900), wantError: ErrNoAudio}, {after: time.Millisecond, one: named, two: quietSide(901), wantError: ErrNoAudio},
			{after: later, one: named, two: quietSide(1000), wantError: ErrMedia}},
		"a count that starts again": {{one: named, two: quietSide(900), wantError: ErrNoAudio}, {after: later, one: named, two: quietSide(10), wantError: ErrNoAudio},
			{after: later, one: named, two: quietSide(100), wantError: ErrMedia}},
	} {
		n := newNG(t, map[string]string{"unsubscribe": "d6:result2:oke",
			"create": benc(m{"result": "ok", "sdp": "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 20000 RTP/AVP 0\r\na=sendrecv\r\na=rtcp:20001\r\n"})})
		now := time.Unix(1000, 0)
		s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: true, now: func() time.Time { return now }}
		for i, st := range steps {
			now = now.Add(st.after)
			n.set("query", queryOf(0, st.one, st.two))
			before := count(n.commands(), "create")
			_, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"})
			made := count(n.commands(), "create") > before
			if st.recorded && (err != nil || !made) || !st.recorded && (!errors.Is(err, st.wantError) || made) {
				t.Errorf("%s, look %d: %v, made a copy: %v", name, i+1, err, made)
			}
		}
	}
}

// Each further recording server is dialled with a subscription of its own, moments after the one before: what the looks told of a quiet side holds for it too.
func TestAQuietSideDoesNotKeepTheOtherServersFromBeingDialled(t *testing.T) {
	section := "m=audio 30000 RTP/AVP 0\r\na=recvonly\r\n"
	answer := "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n" + section + section
	for name, c := range map[string]struct {
		mode        string
		first       string // what the first server answers
		wantServers int
	}{
		"the second server takes over from the first": {mode: ModeActiveStandby, first: "503 Service Unavailable", wantServers: 1},
		"both servers in parallel":                    {mode: ModeParallel, first: "200", wantServers: 2},
	} {
		n := newNG(t, map[string]string{"query": queryOf(0, sideOf("PCMU/8000"), quietSide(900)), "unsubscribe": "d6:result2:oke", "create answer": "d6:result2:oke",
			"connect": "d6:result2:oke", "create": benc(m{"result": "ok", "sdp": "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 20000 RTP/AVP 0\r\na=sendrecv\r\na=rtcp:20001\r\n"})})
		one, two := newRecorder(t, c.first), newRecorder(t, "200")
		one.answers(answer)
		two.answers(answer)
		// the relay lists the legs on the sides of the call once they are connected
		var legs []string
		n.on("connect", func(req string) {
			x := legTagIn.FindStringSubmatch(req)
			legs = append(legs, x[2])
			quiet := quietSide(900)
			var subs []any
			for _, l := range legs {
				subs = append(subs, m{"tag": l, "type": "pub/sub"})
			}
			quiet["subscribers"] = subs
			n.set("query", queryOf(0, sideOf("PCMU/8000", legs...), quiet))
		})
		now := time.Unix(1000, 0)
		sub := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: true, now: func() time.Time { return now }}
		svc := &Service{Group: Group{Servers: []string{one.addr, two.addr}, Mode: c.mode, Parallel: 2,
			Dialer: &UDPDialer{Media: sub, Local: "127.0.0.1:0", FromURI: "sip:sbc@127.0.0.1", URI: func(s string) string { return "sip:rec@" + s }}}}
		r := Request{CallID: "c", FromTag: "ft", ToTag: "tt", Caller: "sip:a@192.0.2.1", Emergency: true}
		if st, err := svc.Start(context.Background(), r); !errors.Is(err, ErrNoAudio) {
			t.Fatalf("%s: the first look cannot tell: %+v %v", name, st, err)
		}
		now = now.Add(2 * time.Second)
		st, err := svc.Start(context.Background(), r)
		if err != nil || !st.Recording || len(st.Servers) != c.wantServers || !slices.Contains(st.Servers, two.addr) {
			t.Errorf("%s: %+v %v (%v)", name, st, err, st.why)
		}
		_ = svc.Stop(context.Background(), "c")
	}
}

// What was heard of a call before the node gave its role up says nothing when it takes the call back.
func TestTheMarksOfTheSidesGoWithTheRole(t *testing.T) {
	n := newNG(t, map[string]string{"query": queryOf(0, quietSide(900), quietSide(900))})
	now, left := time.Unix(1000, 0), false
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: true, now: func() time.Time { return now }, Left: func() bool { return left }}
	look := func() error {
		_, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"})
		return err
	}
	if err := look(); !errors.Is(err, ErrNoAudio) {
		t.Fatal(err)
	}
	left = true
	s.HasLeft() // the watcher asks in every round
	left, now = false, now.Add(time.Hour)
	n.set("query", queryOf(0, quietSide(5000), quietSide(5000)))
	if err := look(); !errors.Is(err, ErrNoAudio) {
		t.Fatalf("an old mark was compared with: %v", err)
	}
}

// A node that becomes active has its relay write every session, those it loaded from the other node too ("cli active"), and a relay that started again loads its own
// and writes them the same way: that a session was written says nothing of who made it. It was made here when it is younger than the run of the relay, and than the
// time this node has been the active one.
func TestASessionThatWasOnlyLoadedIsNotAskedForASubscription(t *testing.T) {
	at := func(sec int64) func() time.Time { return func() time.Time { return time.Unix(sec, 0) } }
	zero := func() time.Time { return time.Time{} }
	for name, c := range map[string]struct {
		statistics string
		since      func() time.Time
		want       string
	}{
		"made here":                                  {statistics: runsFor(100), since: at(920), want: "subscribe request"},
		"loaded by a relay that started again":       {statistics: runsFor(10), since: at(920), want: "create"},
		"from before this node became the active":    {statistics: runsFor(100), since: at(960), want: "create"},
		"just when this node became the active":      {statistics: runsFor(100), since: at(948), want: "create"},
		"since when this node is active: not known":  {statistics: runsFor(100), since: zero, want: "create"},
		"the relay does not tell since when it runs": {statistics: refusal("no"), since: at(920), want: "create"},
	} {
		n := newNG(t, map[string]string{"query": queryOf(5, sideOf("PCMU/8000"), sideOf("PCMU/8000")), "statistics": c.statistics, "unsubscribe": "d6:result2:oke",
			"subscribe request": benc(m{"result": "ok", "sdp": plainOffer, "to-tag": "sub"}),
			"create":            benc(m{"result": "ok", "sdp": "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 20000 RTP/AVP 0\r\na=sendrecv\r\na=rtcp:20001\r\n"})})
		s := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: true, Fresh: func(string) bool { return true }, Since: c.since, now: at(1000)}
		if _, err := s.Subscribe(context.Background(), "c", []string{"ft", "tt"}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		made := slices.DeleteFunc(n.commands(), func(x string) bool { return x == "query" })
		if len(made) == 0 || made[0] != c.want {
			t.Errorf("%s: the relay was sent %v, want %s first", name, made, c.want)
		}
	}
}

func TestARelayThatDoesNotSayHowLongItRunsIsWrittenToTheJournalOnceAMinute(t *testing.T) {
	for name, statistics := range map[string]string{
		"it refuses":            refusal("no"),
		"no uptime in it":       benc(m{"result": "ok", "statistics": m{"totalstatistics": m{}}}),
		"not a number":          benc(m{"result": "ok", "statistics": m{"totalstatistics": m{"uptime": "soon"}}}),
		"a number below it":     runsFor(-1),
		"too large":             runsFor(10_000_000_000),
		"a reason of two lines": refusal("no\nALARM: not one"),
	} {
		n := newNG(t, map[string]string{"statistics": statistics})
		var lines []string
		now := time.Unix(1000, 0)
		s := &Subscriber{Client: &relay.Client{Addr: n.addr}, now: func() time.Time { return now },
			Logf: func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }}
		for _, after := range []time.Duration{0, 59 * time.Second, time.Second} {
			now = now.Add(after)
			if s.madeHere(context.Background(), time.Unix(sessionMade, 0)) {
				t.Errorf("%s: a session of unknown age counts as made here", name)
			}
		}
		if len(lines) != 2 || !strings.Contains(lines[0], "how long it runs") || strings.Contains(lines[0], "\n") {
			t.Errorf("%s: the journal has %q, want one line at once and one a minute later", name, lines)
		}
	}
}
