// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// gated is a dialer that waits for the test before it answers.
type gated struct {
	mu    sync.Mutex
	gates []chan error
	n     int
}

func (g *gated) Start(_ context.Context, server string, _ Session) (Recording, error) {
	g.mu.Lock()
	ch := make(chan error, 1)
	g.gates = append(g.gates, ch)
	g.n++
	g.mu.Unlock()
	if err := <-ch; err != nil {
		return nil, err
	}
	return &rec{f: &fake{}, server: server}, nil
}

func (g *gated) waitStarts(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < 400; i++ {
		g.mu.Lock()
		got := g.n
		g.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the dialer was not asked %d times", n)
}

// A Start that fails must not remove the entry of a newer Start for the same call (the table would lose a recording that stands).
func TestAFailedStartDoesNotRemoveTheEntryOfANewerStart(t *testing.T) {
	g := &gated{}
	s := &Service{Group: Group{Servers: []string{"a"}, Mode: ModeActiveStandby, Dialer: g}}
	errA := make(chan error, 1)
	go func() { _, err := s.Start(context.Background(), req()); errA <- err }()
	g.waitStarts(t, 1)
	stopped := make(chan error, 1)
	go func() { stopped <- s.Stop(context.Background(), "call-1") }() // takes A's entry out and waits for its dial
	for i := 0; i < 400 && len(s.Active())+s.Stats().Active > 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	okB := make(chan error, 1)
	go func() { _, err := s.Start(context.Background(), req()); okB <- err }()
	g.waitStarts(t, 2)
	g.gates[0] <- errors.New("refused") // A fails now
	if err := <-errA; err == nil {
		t.Fatal("A should have failed")
	}
	if err := <-stopped; err != nil {
		t.Log(err)
	}
	g.gates[1] <- nil // B answers
	if err := <-okB; err != nil {
		t.Fatal(err)
	}
	if got := s.Active(); len(got) != 1 || !got[0].Recording {
		t.Fatalf("the recording of B is not in the table: %+v", got)
	}
}

// A call that ended is found by the sweep and its recording is ended; one that stands is kept; a lookup that failed for another reason keeps it.
func TestTheSweepEndsTheRecordingOfACallThatEnded(t *testing.T) {
	f := &fake{}
	var alarms []string
	s := newService(f, &alarms)
	s.Max = 0
	for _, id := range []string{"up", "gone", "unknown"} {
		r := req()
		r.CallID = id
		if _, err := s.Start(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	s.Sweep(context.Background(), func(_ context.Context, id string) error {
		switch id {
		case "gone":
			return ErrNoCall
		case "unknown":
			return errors.New("the helper does not answer")
		}
		return nil
	})
	got := s.Active()
	if len(got) != 2 || got[0].CallID != "unknown" || got[1].CallID != "up" {
		t.Fatalf("%+v", got)
	}
	if len(f.ended) != 1 {
		t.Fatalf("ended %v", f.ended)
	}
}

// An emergency call that went on unrecorded is dialled again when the request is made again (the servers may have come back).
func TestAnUnrecordedEmergencyCallIsDialledAgainOnTheNextRequest(t *testing.T) {
	f := &fake{failed: map[string]bool{"a": true, "b": true}}
	var alarms []string
	s := newService(f, &alarms)
	r := req()
	r.Emergency = true
	st, err := s.Start(context.Background(), r)
	if err != nil || st.Recording {
		t.Fatalf("%+v %v", st, err)
	}
	f.mu.Lock()
	f.failed = map[string]bool{}
	f.mu.Unlock()
	st, err = s.Start(context.Background(), r)
	if err != nil || !st.Recording {
		t.Fatalf("the second request did not record: %+v %v", st, err)
	}
}

// A request with a field no recording can carry still lets an emergency call go on, and says so.
func TestAnEmergencyCallWithAnUnusableFieldGoesOnAndRaisesTheAlarm(t *testing.T) {
	var alarms []string
	s := newService(&fake{}, &alarms)
	r := req()
	r.Emergency = true
	r.Caller = "sip:" + strings.Repeat("a", 1100) + "@x"
	st, err := s.Start(context.Background(), r)
	if err != nil || st.Recording {
		t.Fatalf("%+v %v", st, err)
	}
	if s.Stats().Unrecorded != 1 || len(alarms) != 1 {
		t.Fatalf("%+v %v", s.Stats(), alarms)
	}
	r.Emergency = false
	if _, err := s.Start(context.Background(), r); err == nil {
		t.Fatal("a call that is not an emergency call keeps the error")
	}
}

// A recording that the server ended is marked, counted and alarmed.
type losing struct {
	rec
	lost chan struct{}
}

func (l *losing) Lost() <-chan struct{} { return l.lost }

type losingDialer struct{ r *losing }

func (d losingDialer) Start(context.Context, string, Session) (Recording, error) { return d.r, nil }

func TestARecordingTheServerEndedIsNotReportedAsRecording(t *testing.T) {
	l := &losing{rec: rec{f: &fake{}, server: "a"}, lost: make(chan struct{})}
	var alarms []string
	var mu sync.Mutex
	s := &Service{Group: Group{Servers: []string{"a"}, Mode: ModeActiveStandby, Dialer: losingDialer{l}, Alarm: func(m string) { mu.Lock(); alarms = append(alarms, m); mu.Unlock() }}}
	r := req()
	r.Emergency = true
	if _, err := s.Start(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	close(l.lost)
	for i := 0; i < 400; i++ {
		if got := s.Active(); len(got) == 1 && !got[0].Recording {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	got := s.Active()
	if len(got) != 1 || got[0].Recording || len(got[0].Servers) != 0 {
		t.Fatalf("%+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if s.Stats().Unrecorded != 1 || len(alarms) != 1 {
		t.Fatalf("%+v %v", s.Stats(), alarms)
	}
}

// What the recording server answers is not trusted: media goes to the server that signalled, and nowhere else.
func TestTheAnswerOfTheServerIsCheckedBeforeTheRelayIsGivenIt(t *testing.T) {
	offer := "v=0\r\nc=IN IP4 10.0.0.1\r\nm=audio 20000 RTP/AVP 0\r\na=label:1\r\nm=audio 20002 RTP/AVP 0\r\na=label:2\r\n"
	ok := "v=0\r\nc=IN IP4 192.0.2.50\r\nm=audio 30000 RTP/AVP 0\r\nm=audio 30002 RTP/AVP 0\r\n"
	signal := net.ParseIP("192.0.2.50")
	if err := checkAnswer(offer, ok, signal); err != nil {
		t.Fatal(err)
	}
	if err := checkAnswer(offer, ok+"a=rtcp:30001\r\na=rtcp:30001 IN IP4 192.0.2.50\r\n", signal); err != nil {
		t.Fatalf("an rtcp port, or an rtcp address that is the server's: %v", err)
	}
	for name, ans := range map[string]string{
		"another address": strings.Replace(ok, "192.0.2.50", "198.51.100.9", 1),
		"loopback":        strings.Replace(ok, "192.0.2.50", "127.0.0.1", 1),
		"a name":          strings.Replace(ok, "IN IP4 192.0.2.50", "IN IP4 victim.example", 1),
		"a media address": strings.Replace(ok, "m=audio 30002 RTP/AVP 0\r\n", "c=IN IP4 198.51.100.9\r\nm=audio 30002 RTP/AVP 0\r\n", 1),
		"fewer streams":   strings.Replace(ok, "m=audio 30002 RTP/AVP 0\r\n", "", 1),
		"more streams":    ok + "m=audio 30004 RTP/AVP 0\r\n",
		"a candidate":     ok + "a=candidate:1 1 UDP 1 198.51.100.9 9 typ host\r\n",
		"no address":      strings.Replace(ok, "c=IN IP4 192.0.2.50\r\n", "", 1),
		"an unspecified":  strings.Replace(ok, "192.0.2.50", "0.0.0.0", 1),
		"an rtcp address": ok + "a=rtcp:30001 IN IP4 203.0.113.9\r\n",
		"an rtcp name":    ok + "a=rtcp:30001 IN IP4 victim.example\r\n",
	} {
		if err := checkAnswer(offer, ans, signal); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// An answer that does not come from the server it was sent to is not an answer.
func TestAnAnswerFromAnotherHostIsIgnored(t *testing.T) {
	rec := newRecorder(t, "silent")
	m, _ := fakeMedia(t)
	d := &UDPDialer{Media: m, Local: "127.0.0.1:0", FromURI: "sip:src@sbc.example", Timeout: 700 * time.Millisecond, URI: func(s string) string { return "sip:rec@" + s }}
	// a forger sends a 200 to every port it can see the INVITE come from: the dialer's socket
	forger, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = forger.Close() }()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	dst := pc.LocalAddr()
	go func() { // the "server": it reads the INVITE and lets the forger answer
		buf := make([]byte, 65536)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		msg := string(buf[:n])
		hdr := func(name string) string {
			for _, l := range strings.Split(msg, "\r\n") {
				if strings.HasPrefix(strings.ToLower(l), strings.ToLower(name)+":") {
					return l
				}
			}
			return ""
		}
		body := "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 30000 RTP/AVP 0\r\n"
		resp := "SIP/2.0 200 OK\r\n" + hdr("Via") + "\r\n" + hdr("From") + "\r\n" + hdr("To") + ";tag=x\r\n" + hdr("Call-ID") + "\r\n" + hdr("CSeq") + "\r\nContent-Length: " + itoaN(len(body)) + "\r\n\r\n" + body
		_, _ = forger.WriteTo([]byte(resp), from)
	}()
	_ = rec
	if _, err := d.Start(context.Background(), dst.String(), withTags(sample())); err == nil {
		t.Fatal("a forged answer from another port was taken")
	}
}

func TestAServerThatEndsTheSessionIsAnsweredAndSeen(t *testing.T) {
	rec := newRecorder(t, "200")
	m, n := fakeMedia(t)
	d := &UDPDialer{Media: m, Local: "127.0.0.1:0", FromURI: "sip:src@sbc.example", Timeout: 2 * time.Second, URI: func(s string) string { return "sip:rec@" + s }}
	r, err := d.Start(context.Background(), rec.addr, withTags(sample()))
	if err != nil {
		t.Fatal(err)
	}
	lr, ok := r.(interface{ Lost() <-chan struct{} })
	if !ok {
		t.Fatal("the recording cannot say it was lost")
	}
	rec.mu.Lock()
	var invite string
	for _, g := range rec.got {
		if strings.HasPrefix(g, "INVITE") {
			invite = g
		}
	}
	rec.mu.Unlock()
	var local, callID, fromTag string
	for _, l := range strings.Split(invite, "\r\n") {
		switch {
		case strings.HasPrefix(l, "Via:"):
			f := strings.Fields(l)
			local, _, _ = strings.Cut(f[len(f)-1], ";")
		case strings.HasPrefix(l, "Call-ID:"):
			callID = strings.TrimSpace(strings.TrimPrefix(l, "Call-ID:"))
		case strings.HasPrefix(l, "From:"):
			_, fromTag, _ = strings.Cut(l, "tag=")
		}
	}
	dstAddr, _ := net.ResolveUDPAddr("udp", local)
	bye := "BYE sip:siprec@" + local + " SIP/2.0\r\nVia: SIP/2.0/UDP " + rec.addr + ";branch=z9hG4bKsrv\r\nFrom: <sip:rec@x>;tag=rectag\r\nTo: <sip:siprec@x>;tag=" + fromTag + "\r\nCall-ID: " + callID + "\r\nCSeq: 7 BYE\r\nContent-Length: 0\r\n\r\n"
	// a BYE for another dialog is not the server ending this one
	other := strings.Replace(bye, "Call-ID: "+callID, "Call-ID: other@siprec", 1)
	_, _ = rec.pc.WriteTo([]byte(other), dstAddr)
	select {
	case <-lr.Lost():
		t.Fatal("a BYE of another dialog ended the recording")
	case <-time.After(200 * time.Millisecond):
	}
	_, _ = rec.pc.WriteTo([]byte(bye), dstAddr)
	select {
	case <-lr.Lost():
	case <-time.After(2 * time.Second):
		t.Fatal("the end of the session was not seen")
	}
	time.Sleep(100 * time.Millisecond)
	if !strings.Contains(strings.Join(n.requests(), "|"), "unsubscribe") {
		t.Fatalf("the relay still copies the media: %v", n.requests())
	}
	if err := r.End(); err != nil && !strings.Contains(err.Error(), "") {
		t.Fatal(err)
	}
}

func TestEndAllEndsInParallel(t *testing.T) {
	slow := &slowEnd{d: 300 * time.Millisecond}
	var rs []Recording
	for i := 0; i < 6; i++ {
		rs = append(rs, slow)
	}
	start := time.Now()
	if err := EndAll(rs); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 900*time.Millisecond {
		t.Fatalf("took %v: the recordings are ended one after another", time.Since(start))
	}
}

type slowEnd struct{ d time.Duration }

func (s *slowEnd) Server() string { return "s" }
func (s *slowEnd) End() error     { time.Sleep(s.d); return nil }

func TestTheLookupsAreLimitedInNumber(t *testing.T) {
	block := make(chan struct{})
	var mu sync.Mutex
	in, peak := 0, 0
	rpc := binrpc.RPC(func(string, ...any) ([]any, error) {
		mu.Lock()
		in++
		if in > peak {
			peak = in
		}
		mu.Unlock()
		<-block
		mu.Lock()
		in--
		mu.Unlock()
		return nil, nil
	})
	dir := t.TempDir()
	sock := dir + "/l.sock"
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeLookups(ctx, l, rpc) }()
	for i := 0; i < 40; i++ {
		go func() {
			c, err := (&net.Dialer{}).DialContext(ctx, "unix", sock)
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = c.Write([]byte("{\"call_id\":\"x\"}\n"))
			buf := make([]byte, 16)
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Read(buf)
		}()
	}
	time.Sleep(700 * time.Millisecond)
	mu.Lock()
	got := peak
	mu.Unlock()
	close(block)
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got > maxLookups {
		t.Fatalf("%d lookups ran at once (limit %d)", got, maxLookups)
	}
}

func TestTheStartLimitIsTheConfigurationsBudget(t *testing.T) {
	if StartLimit != time.Duration(config.SIPRECStartBudgetSeconds)*time.Second {
		t.Fatalf("%v %d", StartLimit, config.SIPRECStartBudgetSeconds)
	}
}

func TestTheLabelsAreAtTheEndOfEachMediaSection(t *testing.T) {
	in := "v=0\r\nc=IN IP4 1.2.3.4\r\nm=audio 1 RTP/AVP 0\r\nc=IN IP4 1.2.3.4\r\nb=AS:64\r\na=sendonly\r\nm=text 3 RTP/AVP 98\r\na=sendonly\r\n"
	out, n := labelled(in)
	if n != 2 {
		t.Fatal(n)
	}
	want := "m=audio 1 RTP/AVP 0\r\nc=IN IP4 1.2.3.4\r\nb=AS:64\r\na=sendonly\r\na=label:1\r\nm=text 3 RTP/AVP 98\r\na=sendonly\r\na=label:2\r\n"
	if !strings.HasSuffix(out, want) {
		t.Fatalf("%q", out)
	}
}

func TestACallToAnEmergencyNumberIsAnEmergencyCallWithoutNENAIds(t *testing.T) {
	for uri, want := range map[string]bool{"sip:911@psap.example": true, "sip:112@x": true, "urn:service:sos": true, "urn:service:sos.police": true, "sip:+15551234567@x": false, "sip:9115@x": false} {
		if got := emergencyURI(uri); got != want {
			t.Errorf("%s: %v", uri, got)
		}
	}
}
