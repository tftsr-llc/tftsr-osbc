// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/lost"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testAPI(t *testing.T, route routeFunc) (*api, *httptest.Server, *syncBuf) {
	t.Helper()
	logs := &syncBuf{}
	a := newAPI(route, func() int { return 1 }, "urn:service:sos", 2, logs)
	s := httptest.NewServer(a.handler())
	t.Cleanup(s.Close)
	return a, s, logs
}

func post(t *testing.T, url string, h http.Header, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url+"/v1/route", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if h != nil {
		req.Header = h
	}
	return do(t, req)
}

func do(t *testing.T, req *http.Request) (int, string) {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(b)
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return do(t, req)
}

func TestTheRequestBecomesAQueryAndTheReplyIsTheTrunkAlone(t *testing.T) {
	var got lost.Query
	_, s, _ := testAPI(t, func(_ context.Context, q lost.Query) (string, lost.Reason) {
		got = q
		return "psap-a", lost.ReasonRouted
	})
	h := http.Header{}
	h.Set("Content-Type", "application/pidf+xml")
	h.Set("Lost-Service", "urn:service:sos.fire")
	h.Add("Lost-Geolocation", "<cid:a@b>")
	h.Add("Lost-Geolocation", "<geo:1,2>")
	h.Set("Lost-Geolocation-Routing", "yes")
	h.Set("Lost-Content-Id", "<a@b>")
	h.Set("Lost-Call-Id", "urn:emergency:uid:callid:abc:sbc.example")
	h.Set("Lost-Incident-Id", "urn:emergency:uid:incidentid:def:sbc.example")
	h.Set("Lost-Sip-Call-Id", "abc@192.0.2.1")
	code, body := post(t, s.URL, h, "<presence/>")
	if code != http.StatusOK || body != "trunk=psap-a" {
		t.Fatalf("%d %q", code, body)
	}
	m := got.Message
	if got.SIPCallID != "abc@192.0.2.1" {
		t.Errorf("SIP Call-ID %q", got.SIPCallID)
	}
	if got.Service != "urn:service:sos.fire" || got.CallID != "urn:emergency:uid:callid:abc:sbc.example" || got.IncidentTrackingID != "urn:emergency:uid:incidentid:def:sbc.example" ||
		!slices.Equal(m.Geolocation, lost.HeaderValues{"<cid:a@b>", "<geo:1,2>"}) || m.GeolocationRouting != "yes" || m.ContentID != "<a@b>" ||
		m.ContentType != "application/pidf+xml" || string(m.Body) != "<presence/>" {
		t.Errorf("%q %q %q %q %q %q %q %d", got.Service, got.CallID, got.IncidentTrackingID, []string(m.Geolocation), m.GeolocationRouting, m.ContentID, m.ContentType, len(m.Body))
	}
}

func TestACallWithoutAServiceURNIsAskedForTheConfiguredService(t *testing.T) {
	var service string
	_, s, _ := testAPI(t, func(_ context.Context, q lost.Query) (string, lost.Reason) {
		service = q.Service
		return "", lost.ReasonNoLocation
	})
	code, body := post(t, s.URL, nil, "")
	if code != http.StatusOK || body != "reason=no-location" || service != "urn:service:sos" {
		t.Fatalf("%d %q service %q", code, body, service)
	}
}

func TestBadAndOversizedRequestsAreRefusedWithAReason(t *testing.T) {
	asked := false
	_, s, _ := testAPI(t, func(context.Context, lost.Query) (string, lost.Reason) {
		asked = true
		return "x", lost.ReasonRouted
	})
	twice := http.Header{"Lost-Service": {"urn:service:sos", "urn:service:sos.police"}}
	if code, body := post(t, s.URL, twice, ""); code != http.StatusBadRequest || body != "reason=bad-request" {
		t.Errorf("a single-valued header twice: %d %q", code, body)
	}
	if code, body := post(t, s.URL, nil, strings.Repeat("a", maxRequestBody+1)); code != http.StatusRequestEntityTooLarge || body != "reason=too-large" {
		t.Errorf("a body over the limit: %d %q", code, body)
	}
	// without a declared length
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.URL+"/v1/route", io.MultiReader(strings.NewReader(strings.Repeat("a", maxRequestBody+1))))
	if err != nil {
		t.Fatal(err)
	}
	if code, body := do(t, req); code != http.StatusRequestEntityTooLarge || body != "reason=too-large" {
		t.Errorf("a chunked body over the limit: %d %q", code, body)
	}
	if code, _ := get(t, s.URL+"/v1/route"); code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", code)
	}
	if asked {
		t.Error("a refused request was routed")
	}
}

func TestRequestsBeyondTheConcurrencyLimitGetOverload(t *testing.T) {
	entered, release := make(chan struct{}, 2), make(chan struct{})
	_, s, _ := testAPI(t, func(context.Context, lost.Query) (string, lost.Reason) {
		entered <- struct{}{}
		<-release
		return "a", lost.ReasonRouted
	})
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			res, err := http.Post(s.URL+"/v1/route", "text/plain", nil) //nolint:noctx // a test
			if err == nil {
				_ = res.Body.Close()
			}
		})
	}
	<-entered
	<-entered
	code, body := post(t, s.URL, nil, "")
	close(release)
	wg.Wait()
	if code != http.StatusServiceUnavailable || body != "reason=overload" {
		t.Fatalf("%d %q", code, body)
	}
}

func TestAPanicFailsThatRequestWithoutItsValue(t *testing.T) {
	_, s, logs := testAPI(t, func(context.Context, lost.Query) (string, lost.Reason) { panic("geo:12.5,45.5") })
	code, body := post(t, s.URL, nil, "")
	if code != http.StatusInternalServerError || body != "reason=internal" {
		t.Fatalf("%d %q", code, body)
	}
	if strings.Contains(logs.String(), "12.5") {
		t.Error("the panic value was logged")
	}
}

func TestHealthAndCountersAndNothingOfTheLocationInThemOrTheLog(t *testing.T) {
	a, s, logs := testAPI(t, func(_ context.Context, q lost.Query) (string, lost.Reason) {
		if len(q.Message.Geolocation) > 0 {
			return "psap-a", lost.ReasonRouted
		}
		return "", lost.ReasonTimeout
	})
	st := httptest.NewServer(a.status())
	defer st.Close()
	// the routing port (for the signalling service alone) serves routing alone
	for _, path := range []string{"/healthz", "/metrics"} {
		if code, _ := get(t, s.URL+path); code != http.StatusNotFound {
			t.Errorf("the routing port serves %s: %d", path, code)
		}
	}
	if code, _ := post(t, st.URL, nil, ""); code != http.StatusNotFound {
		t.Errorf("the status port routes: %d", code)
	}
	if code, body := get(t, st.URL+"/healthz"); code != http.StatusOK || body != "ok\n" {
		t.Errorf("health: %d %q", code, body)
	}
	h := http.Header{}
	h.Set("Lost-Geolocation", "<geo:37.4221,-122.0841>")
	h.Set("Lost-Sip-Call-Id", "abc123@pbx\twith space")
	h.Set("Content-Type", "application/pidf+xml")
	post(t, s.URL, h, "<pos>37.4221 -122.0841</pos>")
	post(t, s.URL, nil, "")
	post(t, s.URL, nil, "")
	_, m := get(t, st.URL+"/metrics")
	for _, want := range []string{
		`osbc_lost_requests_total{outcome="routed"} 1`, `osbc_lost_requests_total{outcome="timeout"} 2`, `osbc_lost_requests_total{outcome="overload"} 0`,
		`osbc_lost_request_duration_seconds_bucket{le="+Inf"} 3`, `osbc_lost_request_duration_seconds_count 3`, "osbc_lost_request_duration_seconds_sum ",
		"osbc_lost_servers_unavailable 1",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %q:\n%s", want, m)
		}
	}
	for what, text := range map[string]string{"metrics": m, "log": logs.String()} {
		for _, secret := range []string{"37.4221", "122.0841", "geo:", "urn:service"} {
			if strings.Contains(text, secret) {
				t.Errorf("%s holds %q:\n%s", what, secret, text)
			}
		}
	}
	for _, want := range []string{`call="abc123@pbx\twith space" outcome=routed trunk=psap-a`, `call="" outcome=timeout`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log lacks %q:\n%s", want, logs.String())
		}
	}
}

func TestTheServerHasTimeoutsAndAHeaderLimit(t *testing.T) {
	a, _, _ := testAPI(t, nil)
	s := a.server(a.handler())
	if s.IdleTimeout > 2*time.Second {
		t.Errorf("an idle connection is kept %v", s.IdleTimeout)
	}
	if s.ReadHeaderTimeout <= 0 || s.ReadHeaderTimeout > 2*time.Second || s.ReadTimeout <= 0 || s.ReadTimeout > 5*time.Second ||
		s.WriteTimeout <= 1500*time.Millisecond || s.WriteTimeout > 10*time.Second || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 || s.MaxHeaderBytes > 16<<10 || s.ErrorLog == nil {
		t.Errorf("%v %v %v %v %d", s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout, s.MaxHeaderBytes)
	}
}

func TestOnlyALoopbackAddressIsListenedOn(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:0", "[::]:0", ":8095", "localhost:8095", "192.0.2.1:8095", "10.0.0.1:0", "[::ffff:127.0.0.1]:0", "[fe80::1%lo0]:0", "127.0.0.1", ""} {
		if l, err := listenLoopback(bad, 4); err == nil {
			_ = l.Close()
			t.Errorf("%q was accepted", bad)
		}
	}
	l, err := listenLoopback("127.0.0.1:0", 4)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}

func TestConnectionsAreCapped(t *testing.T) {
	l, err := listenLoopback("127.0.0.1:0", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for range 2 {
		c, err := net.Dial("tcp", l.Addr().String()) //nolint:noctx // a test
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	first := <-accepted
	select {
	case <-accepted:
		t.Fatal("a second connection was accepted over the cap")
	case <-time.After(100 * time.Millisecond):
	}
	_ = first.Close()
	_ = first.Close() // a second close gives back nothing
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the closed connection did not free its place")
	}
}

func TestAClientThatIsSlowToSendItsBodyHoldsNoRequestSlot(t *testing.T) {
	_, s, _ := testAPI(t, func(context.Context, lost.Query) (string, lost.Reason) { return "a", lost.ReasonRouted })
	for range 2 { // as many as there are slots
		c, err := net.Dial("tcp", s.Listener.Addr().String()) //nolint:noctx // a test
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if _, err := io.WriteString(c, "POST /v1/route HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		// "100 Continue" is sent when the handler starts to read the body
		if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || !strings.Contains(line, "100") {
			t.Fatalf("%q %v", line, err)
		}
	}
	if code, body := post(t, s.URL, nil, ""); code != http.StatusOK || body != "trunk=a" {
		t.Fatalf("%d %q", code, body)
	}
}

func TestTheLogLineOfACallIsRateLimited(t *testing.T) {
	a, s, logs := testAPI(t, func(context.Context, lost.Query) (string, lost.Reason) { return "a", lost.ReasonRouted })
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	a.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	for range logBurst + 25 {
		post(t, s.URL, nil, "")
	}
	if n := strings.Count(logs.String(), "outcome="); n != logBurst {
		t.Fatalf("%d lines for a burst, want %d", n, logBurst)
	}
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	post(t, s.URL, nil, "")
	if l := logs.String(); !strings.Contains(l, "25 call log lines suppressed") || strings.Count(l, "outcome=") != logBurst+1 {
		t.Errorf("after a second:\n%s", l[max(0, len(l)-400):])
	}
	st := httptest.NewServer(a.status())
	defer st.Close()
	if _, m := get(t, st.URL+"/metrics"); !strings.Contains(m, "osbc_lost_log_lines_suppressed_total 25\n") {
		t.Errorf("the suppressed lines are not counted:\n%s", m)
	}
}

type brokenListener struct{ net.Listener }

func (brokenListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }

func TestAStatusServerThatFailsDoesNotStopRouting(t *testing.T) {
	a, _, _ := testAPI(t, func(context.Context, lost.Query) (string, lost.Reason) { return "a", lost.ReasonRouted })
	l, err := listenLoopback("127.0.0.1:0", 4)
	if err != nil {
		t.Fatal(err)
	}
	sl, err := listenLoopback("127.0.0.1:0", 4)
	if err != nil {
		t.Fatal(err)
	}
	var errs syncBuf
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, a, l, brokenListener{sl}, &errs) }()
	for end := time.Now().Add(5 * time.Second); !strings.Contains(errs.String(), "no health or counters") && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if len(done) > 0 {
			break
		}
	}
	if len(done) > 0 {
		t.Fatalf("routing stopped: %v", <-done)
	}
	if code, body := post(t, "http://"+l.Addr().String(), nil, ""); code != http.StatusOK || body != "trunk=a" {
		t.Errorf("%d %q", code, body)
	}
	if !strings.Contains(errs.String(), "no health or counters") {
		t.Errorf("not said: %q", errs.String())
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// The alarm of the management service reads the count of servers, to tell one that is unavailable from all of them.
func TestTheMetricsSayHowManyServersAreConfigured(t *testing.T) {
	a, _, _ := testAPI(t, func(context.Context, lost.Query) (string, lost.Reason) { return "", lost.ReasonTimeout })
	a.servers = 3
	st := httptest.NewServer(a.status())
	defer st.Close()
	_, m := get(t, st.URL+"/metrics")
	if !strings.Contains(m, "# TYPE osbc_lost_servers gauge\nosbc_lost_servers 3\n") {
		t.Errorf("%s", m)
	}
	if !strings.Contains(m, "osbc_lost_servers_unavailable 1") {
		t.Errorf("%s", m)
	}
}
