// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

const startBody = `{"call_id":"call-1"}`

// retryControl is a Control whose waits end at once: each is counted, and during runs inside it.
func retryControl(f *fake, during func(c *Control)) (*Control, *[]time.Duration) {
	c, _ := controlFor(f)
	waits := &[]time.Duration{}
	c.after = func(d time.Duration) <-chan time.Time {
		*waits = append(*waits, d)
		if during != nil {
			during(c)
		}
		done := make(chan time.Time, 1)
		done <- time.Time{}
		return done
	}
	return c, waits
}

// A first look that cannot tell is followed by one more, and only one.
func TestAStartByHandLooksAgainOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		first, second error
		code          int
		waits, dials  int
	}{
		"audio at the second look":     {first: errCannotTell, code: http.StatusOK, waits: 1, dials: 2},
		"silent at the second look":    {first: errCannotTell, second: ErrNoAudio, code: http.StatusConflict, waits: 1, dials: 2},
		"still cannot tell":            {first: errCannotTell, second: errCannotTell, code: http.StatusConflict, waits: 1, dials: 2},
		"known to be silent":           {first: ErrNoAudio, code: http.StatusConflict, dials: 1},
		"no session":                   {first: ErrNoSession, code: http.StatusConflict, dials: 1},
		"the relay gives no copy":      {first: ErrMedia, code: http.StatusBadGateway, dials: 1},
		"the second look has no ports": {first: errCannotTell, second: ErrPorts, code: http.StatusTooManyRequests, waits: 1, dials: 2},
	} {
		f := &fake{err: tc.first}
		c, waits := retryControl(f, func(*Control) { f.err = tc.second })
		w := do(c, http.MethodPost, "/v1/recordings", startBody)
		if w.Code != tc.code || len(*waits) != tc.waits || len(f.calls) != tc.dials {
			t.Errorf("%s: %d %s, waits %v, dials %v", name, w.Code, w.Body, *waits, f.calls)
		}
		if len(*waits) == 1 && (*waits)[0] != lookApart {
			t.Errorf("%s: waited %v", name, *waits)
		}
		if tc.code == http.StatusConflict && !strings.Contains(w.Body.String(), `"no_audio"`) {
			t.Errorf("%s: %s", name, w.Body)
		}
	}
}

// While one start waits, the service lists, ends and starts other recordings.
func TestAStartThatWaitsHoldsNothingUp(t *testing.T) {
	f := &fake{err: errCannotTell}
	c, _ := retryControl(f, func(c *Control) {
		f.err = nil
		done := make(chan struct{})
		go func() {
			defer close(done)
			other := req()
			other.CallID = "call-2"
			if st, err := c.Svc.Start(context.Background(), other); err != nil || !st.Recording {
				t.Errorf("another call during the wait: %+v %v", st, err)
			}
			if l := c.Svc.Active(); len(l) != 1 || c.Svc.has("call-1") {
				t.Errorf("during the wait: %+v", l)
			}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("another recording was held up by the wait")
		}
	})
	if w := do(c, http.MethodPost, "/v1/recordings", startBody); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
}

// An administrator's end that comes while a start waits is kept: the call is not recorded after it.
func TestAnEndDuringTheWaitKeepsTheCallUnrecorded(t *testing.T) {
	f := &fake{err: errCannotTell}
	c, _ := retryControl(f, func(c *Control) {
		f.err = nil
		do(c, http.MethodDelete, "/v1/recordings/call-1", "")
	})
	w := do(c, http.MethodPost, "/v1/recordings", startBody)
	if w.Code != http.StatusConflict || len(f.calls) != 1 || len(c.Svc.Active()) != 0 {
		t.Fatalf("%d %s, dials %v", w.Code, w.Body, f.calls)
	}
	// a start asked for after the end is a new one
	if w := do(c, http.MethodPost, "/v1/recordings", startBody); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
}

// A call that ends while a start waits is not dialled again.
func TestACallThatEndsDuringTheWaitIsNotFound(t *testing.T) {
	f := &fake{err: errCannotTell}
	c, _ := retryControl(f, func(c *Control) {
		c.Find = func(string) (Request, error) { return Request{}, ErrNoCall }
	})
	if w := do(c, http.MethodPost, "/v1/recordings", startBody); w.Code != http.StatusNotFound || len(f.calls) != 1 {
		t.Fatalf("%d %s, dials %v", w.Code, w.Body, f.calls)
	}
}

// The wait is inside the request: one that is given up is answered at once, with no further dial.
func TestARequestThatIsGivenUpDoesNotWait(t *testing.T) {
	f := &fake{err: errCannotTell}
	c, _ := controlFor(f)
	ctx, cancel := context.WithCancel(context.Background())
	c.after = func(time.Duration) <-chan time.Time {
		cancel()
		return nil
	}
	w := httptest.NewRecorder()
	c.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/recordings", strings.NewReader(startBody)))
	if w.Code != http.StatusConflict || len(f.calls) != 1 {
		t.Fatalf("%d %s, dials %v", w.Code, w.Body, f.calls)
	}
}

// The whole of it after a takeover, with the relay naming no codec for one side: the first request records a call whose packets grow, and refuses one whose do not.
func TestAStartByHandAfterATakeover(t *testing.T) {
	section := "m=audio 30000 RTP/AVP 0\r\na=recvonly\r\n"
	answer := "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n" + section + section
	for name, tc := range map[string]struct {
		first, later int // the packets of the side with no name, at the first look and after the wait
		other        string
		code, waits  int
	}{
		"audio flows":            {first: 900, later: 1000, code: http.StatusOK, waits: 1}, // no side is named: both are offered the codecs their sides declared
		"one side is named":      {first: 900, later: 900, other: "PCMU/8000", code: http.StatusOK, waits: 1},
		"silent since":           {first: 900, later: 900, code: http.StatusConflict, waits: 1},
		"never carried a packet": {code: http.StatusConflict},
	} {
		other := func(n int) m {
			if tc.other != "" {
				return sideOf(tc.other)
			}
			return quietSide(n)
		}
		n := newNG(t, map[string]string{"query": queryOf(0, other(tc.first), quietSide(tc.first)), "unsubscribe": "d6:result2:oke", "create answer": "d6:result2:oke",
			"connect": "d6:result2:oke", "create": benc(m{"result": "ok", "sdp": "v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 20000 RTP/AVP 0\r\na=sendrecv\r\na=rtcp:20001\r\n"})})
		server := newRecorder(t, "200")
		server.answers(answer)
		var legs []string
		n.on("connect", func(r string) {
			legs = append(legs, legTagIn.FindStringSubmatch(r)[2])
			var subs []any
			for _, l := range legs {
				subs = append(subs, map[string]any{"tag": l, "type": "pub/sub"})
			}
			a, b := sideOf("PCMU/8000"), quietSide(tc.later)
			a["subscribers"], b["subscribers"] = subs, subs
			n.set("query", queryOf(0, a, b))
		})
		now := time.Unix(1000, 0)
		sub := &Subscriber{Client: &relay.Client{Addr: n.addr}, Pair: true, now: func() time.Time { return now },
			Codecs: func(context.Context, string) (CallCodecs, error) {
				return CallCodecs{Caller: "0 PCMU/8000", Callee: "0 PCMU/8000"}, nil
			}}
		svc := &Service{Group: Group{Servers: []string{server.addr}, Mode: ModeActiveStandby,
			Dialer: &UDPDialer{Media: sub, Local: "127.0.0.1:0", FromURI: "sip:sbc@127.0.0.1", URI: func(s string) string { return "sip:rec@" + s }}}}
		waits := 0
		c := &Control{Svc: svc, Find: func(string) (Request, error) {
			return Request{CallID: "call-1", FromTag: "ft", ToTag: "tt", Caller: "sip:a@192.0.2.1"}, nil
		}, after: func(d time.Duration) <-chan time.Time {
			waits++
			now = now.Add(d)
			n.set("query", queryOf(0, other(tc.later), quietSide(tc.later)))
			done := make(chan time.Time, 1)
			done <- now
			return done
		}}
		w := do(c, http.MethodPost, "/v1/recordings", startBody)
		var st Status
		_ = json.Unmarshal(w.Body.Bytes(), &st)
		if w.Code != tc.code || waits != tc.waits || (tc.code == http.StatusOK) != st.Recording {
			t.Errorf("%s: %d %s, %d waits", name, w.Code, w.Body, waits)
		}
		_ = svc.Stop(context.Background(), "call-1")
	}
}

// An end by hand that comes as the second dial is made ends what that dial starts.
func TestAnEndDuringTheSecondDialEndsTheRecording(t *testing.T) {
	f := &fake{err: errCannotTell}
	ended := make(chan struct{})
	c, _ := retryControl(f, func(c *Control) {
		f.err = nil
		f.onDial = func() {
			// the end waits for the dial to finish, so it is asked for beside it
			go func() {
				defer close(ended)
				do(c, http.MethodDelete, "/v1/recordings/call-1", "")
			}()
			for c.Svc.has("call-1") {
				time.Sleep(time.Millisecond)
			}
		}
	})
	do(c, http.MethodPost, "/v1/recordings", startBody)
	<-ended
	if l := c.Svc.Active(); len(l) != 0 || len(f.ended) != 1 {
		t.Fatalf("%+v, ended %v", l, f.ended)
	}
}

// deleteDuringDial asks for the end of the call while the dial stands, and returns once the recording is off the table: the end waits for the dial to finish.
func deleteDuringDial(c *Control, ended chan<- int) {
	go func() { ended <- do(c, http.MethodDelete, "/v1/recordings/call-1", "").Code }()
	for c.Svc.has("call-1") {
		time.Sleep(time.Millisecond)
	}
}

// An end by hand during the first dial is kept: nothing is recorded after it, whatever that dial tells.
func TestAnEndDuringTheFirstDialKeepsTheCallUnrecorded(t *testing.T) {
	for name, tc := range map[string]struct {
		first       error
		code, ended int
	}{
		"the dial cannot tell": {first: errCannotTell, code: http.StatusConflict},
		"the dial records":     {code: http.StatusNotFound, ended: 1},
	} {
		f := &fake{err: tc.first}
		c, waits := retryControl(f, func(*Control) { f.err = nil })
		deleted := make(chan int, 1)
		f.onDial = func() {
			if len(f.calls) == 1 {
				deleteDuringDial(c, deleted)
			}
		}
		w := do(c, http.MethodPost, "/v1/recordings", startBody)
		if code := <-deleted; code != http.StatusNoContent {
			t.Errorf("%s: the end: %d", name, code)
		}
		if w.Code != tc.code || len(f.calls) != 1 || len(*waits) != 0 || len(f.ended) != tc.ended || len(c.Svc.Active()) != 0 {
			t.Errorf("%s: %d %s, dials %v, waits %v, ended %v, standing %+v", name, w.Code, w.Body, f.calls, *waits, f.ended, c.Svc.Active())
		}
	}
}

// An end by hand that comes before the recording is in the table, while the call is looked up, is kept too.
func TestAnEndWhileTheCallIsLookedUpKeepsTheCallUnrecorded(t *testing.T) {
	f := &fake{}
	c, _ := controlFor(f)
	find, asked := c.Find, false
	c.Find = func(id string) (Request, error) {
		if !asked {
			asked = true
			do(c, http.MethodDelete, "/v1/recordings/call-1", "")
		}
		return find(id)
	}
	if w := do(c, http.MethodPost, "/v1/recordings", startBody); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `"not_recorded"`) || len(f.calls) != 0 {
		t.Fatalf("%d %s, dials %v", w.Code, w.Body, f.calls)
	}
	if len(c.waiting) != 0 {
		t.Fatalf("%d requests still counted as waiting", len(c.waiting))
	}
}

// joinDial starts the call, and a second start of it (r) while the first one's dial stands. It gives what the second one got.
func joinDial(t *testing.T, f *fake, s *Service, first, r Request) (Status, error) {
	t.Helper()
	type answer struct {
		st  Status
		err error
	}
	joined := make(chan answer, 1)
	f.onDial = func() {
		f.onDial = nil
		go func() {
			st, err := s.Start(context.Background(), r)
			joined <- answer{st, err}
		}()
		time.Sleep(50 * time.Millisecond) // for the second start to reach the entry
	}
	_, _ = s.Start(context.Background(), first)
	a := <-joined
	return a.st, a.err
}

// A start that joins a dial in progress gets what that dial got: its failure too.
func TestAStartThatJoinsAFailedDialGetsItsError(t *testing.T) {
	var alarms []string
	for name, tc := range map[string]struct {
		dial, want error
		emergency  bool
		ordinary   bool // the start that dials is no emergency, the one that joins it is
	}{
		"cannot tell":               {dial: errCannotTell, want: errCannotTell},
		"no server":                 {dial: errors.New("refused"), want: ErrNoServer},
		"emergency goes on":         {dial: ErrMedia, emergency: true},
		"emergency joins ordinary":  {dial: ErrPorts, emergency: true, ordinary: true},
		"emergency with no audio":   {dial: ErrNoAudio, emergency: true, want: ErrNoAudio},
		"a dial that records works": {},
	} {
		f := &fake{err: tc.dial}
		r := req()
		r.Emergency = tc.emergency
		first := r
		first.Emergency = r.Emergency && !tc.ordinary
		st, err := joinDial(t, f, newService(f, &alarms), first, r)
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) || st.Recording != (tc.dial == nil) {
			t.Errorf("%s: %+v %v", name, st, err)
		}
		// an emergency call that goes on with no recording tells why, so that the watcher tries again as that cause asks
		if tc.emergency && err == nil && !errors.Is(st.why, tc.dial) {
			t.Errorf("%s: why %v, want %v", name, st.why, tc.dial)
		}
	}
}

// The stop of a recording that was ended by hand does not end a newer one of the same call.
func TestTheStopOfOneRecordingLeavesANewerOne(t *testing.T) {
	var alarms []string
	f := &fake{}
	s := newService(f, &alarms)
	_, old, err := s.start(context.Background(), req())
	if err != nil || old == nil {
		t.Fatal(old, err)
	}
	_ = s.Stop(context.Background(), req().CallID)
	if _, err := s.Start(context.Background(), req()); err != nil {
		t.Fatal(err)
	}
	if err := s.stop(req().CallID, old); !errors.Is(err, ErrNotRecorded) || len(s.Active()) != 1 {
		t.Fatalf("%v, standing %+v", err, s.Active())
	}
}
