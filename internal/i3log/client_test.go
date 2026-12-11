// SPDX-License-Identifier: AGPL-3.0-only

package i3log

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func testClient(t *testing.T, f *fakeService, mod func(*ClientConfig)) *Client {
	t.Helper()
	cfg := ClientConfig{BaseURL: f.base(), InsecureHTTP: !strings.HasPrefix(f.base(), "https"), Timeout: 2 * time.Second,
		allowAddr: func(netip.Addr) bool { return true }}
	if strings.HasPrefix(f.base(), "https") {
		pool := x509.NewCertPool()
		pool.AddCert(f.srv.Certificate())
		cfg.RootCAs = pool
	}
	if mod != nil {
		mod(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func testSignerFor(t *testing.T) (*Signer, *testSigner) {
	t.Helper()
	ts := newTestSigner(t, time.Now().Add(24*time.Hour))
	key, chain := writeFiles(t, ts)
	s, err := LoadSigner(SignerConfig{KeyFile: key, ChainFile: chain})
	if err != nil {
		t.Fatal(err)
	}
	return s, ts
}

func TestUnsignedDeliveryAndHeaders(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	res := testClient(t, f, nil).Send(context.Background(), testEvent(t))
	if res.Disposition != Delivered || res.Status != 201 || res.Algorithm != AlgNone || !strings.HasPrefix(res.LogEventID, "urn:emergency:uid:logid:") || res.Err != nil {
		t.Fatalf("%+v", res)
	}
	if len(f.events()) != 1 || f.events()[0]["callIdSIP"] != "AbC123@Caller.Example" {
		t.Errorf("the service saw %v", f.events())
	}
	if ct := f.lastHeader.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content type %q", ct)
	}
}

func TestSignedIsPreferredWhenAKeyExists(t *testing.T) {
	f := newFake(t, false, "EdDSA", "none").start(false)
	defer f.srv.Close()
	s, ts := testSignerFor(t)
	f.set(func() { f.trusted = map[string]bool{thumbOfDER(ts.certDER): true} })
	c := testClient(t, f, func(c *ClientConfig) { c.Signer = s })
	res := c.Send(context.Background(), testEvent(t))
	if res.Disposition != Delivered || res.Algorithm != AlgEdDSA {
		t.Fatalf("%+v", res)
	}
	// the service takes no signed events: the client falls back to unsigned without a failed post
	f.setAlgs("none")
	c2 := testClient(t, f, func(c *ClientConfig) { c.Signer = s })
	before := f.posts.Load()
	if res := c2.Send(context.Background(), testEvent(t)); res.Algorithm != AlgNone || res.Disposition != Delivered || f.posts.Load() != before+1 {
		t.Fatalf("%+v", res)
	}
}

func TestVersionsAreReadOnceAndCached(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	c := testClient(t, f, nil)
	for range 5 {
		if res := c.Send(context.Background(), testEvent(t)); res.Disposition != Delivered {
			t.Fatalf("%+v", res)
		}
	}
	if f.versions.Load() != 1 || f.posts.Load() != 5 {
		t.Errorf("versions %d posts %d", f.versions.Load(), f.posts.Load())
	}
}

func TestPolicyIsReReadAfterItsLifetime(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	now := time.Now()
	c := testClient(t, f, func(c *ClientConfig) { c.PolicyTTL = time.Minute })
	c.now = func() time.Time { return now }
	c.Send(context.Background(), testEvent(t))
	now = now.Add(2 * time.Minute)
	c.Send(context.Background(), testEvent(t))
	if f.versions.Load() != 2 {
		t.Errorf("versions read %d times", f.versions.Load())
	}
}

func TestAStalePolicyIsUsedWhileVersionsIsDown(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	now := time.Now()
	c := testClient(t, f, func(c *ClientConfig) { c.PolicyTTL = time.Minute })
	c.now = func() time.Time { return now }
	c.Send(context.Background(), testEvent(t))
	now = now.Add(time.Hour)
	f.set(func() { f.vStatus = 503 })
	if res := c.Send(context.Background(), testEvent(t)); res.Disposition != Delivered {
		t.Errorf("%+v", res)
	}
}

func TestAlgorithmChangeIsHandledByRereadingVersionsAndResigning(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	s, _ := testSignerFor(t)
	c := testClient(t, f, func(c *ClientConfig) { c.Signer = s })
	if res := c.Send(context.Background(), testEvent(t)); res.Algorithm != AlgNone || res.Disposition != Delivered {
		t.Fatalf("%+v", res)
	}
	f.setAlgs("EdDSA") // the service's policy changed: the cached answer is stale
	res := c.Send(context.Background(), testEvent(t))
	if res.Disposition != Delivered || res.Algorithm != AlgEdDSA || !res.Resigned || f.versions.Load() != 2 || f.posts.Load() != 3 {
		t.Fatalf("%+v versions %d posts %d", res, f.versions.Load(), f.posts.Load())
	}
	// and back
	f.setAlgs("none")
	if res := c.Send(context.Background(), testEvent(t)); res.Disposition != Delivered || res.Algorithm != AlgNone || !res.Resigned {
		t.Fatalf("%+v", res)
	}
}

func TestPersistent438And434AreRetriedLaterNotQuarantined(t *testing.T) {
	for _, status := range []int{438, 434} {
		f := newFake(t, false, "none").start(false)
		f.set(func() { f.status = status })
		c := testClient(t, f, nil)
		res := c.Send(context.Background(), testEvent(t))
		if res.Disposition != Retry || res.Status != status || !res.Resigned || f.posts.Load() != 2 || f.versions.Load() != 2 {
			t.Errorf("%d: %+v posts %d versions %d", status, res, f.posts.Load(), f.versions.Load())
		}
		if res.Err == nil || strings.Contains(res.Err.Error(), "SECRET") {
			t.Errorf("%d: err %v", status, res.Err)
		}
		f.srv.Close()
	}
}

func TestSignatureTheServiceDoesNotTrustIs434(t *testing.T) {
	f := newFake(t, false, "EdDSA").start(false)
	defer f.srv.Close()
	f.set(func() { f.trusted = map[string]bool{"someone-else": true} })
	s, _ := testSignerFor(t)
	res := testClient(t, f, func(c *ClientConfig) { c.Signer = s }).Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || res.Status != 434 {
		t.Fatalf("%+v", res)
	}
}

func TestQuarantinedStatuses(t *testing.T) {
	for _, status := range []int{460, 461, 462, 463} {
		f := newFake(t, false, "none").start(false)
		f.set(func() { f.status = status })
		res := testClient(t, f, nil).Send(context.Background(), testEvent(t))
		if res.Disposition != Quarantine || res.Status != status || f.posts.Load() != 1 || res.Err == nil {
			t.Errorf("%d: %+v posts %d", status, res, f.posts.Load())
		}
		f.srv.Close()
	}
}

func TestRetainedStatuses(t *testing.T) {
	for _, status := range []int{454, 500, 502, 503, 504, 429, 408, 401, 403, 407, 400, 404, 405, 410, 418, 499, 599} {
		f := newFake(t, false, "none").start(false)
		f.set(func() { f.status = status })
		res := testClient(t, f, nil).Send(context.Background(), testEvent(t))
		if res.Disposition != Retry || res.Status != status || f.posts.Load() != 1 || res.Err == nil || strings.Contains(res.Err.Error(), "SECRET") {
			t.Errorf("%d: %+v", status, res)
		}
		if (status == 503 || status == 429) && res.RetryAfter != 7*time.Second {
			t.Errorf("%d: Retry-After %v", status, res.RetryAfter)
		}
		f.srv.Close()
	}
}

func TestRetryAfterIsBounded(t *testing.T) {
	for in, want := range map[string]time.Duration{"7": 7 * time.Second, "0": 0, "-3": 0, "999999": time.Hour, "soon": 0, "": 0, "1e3": 0} {
		if got := parseRetryAfter(in); got != want {
			t.Errorf("%q: %v want %v", in, got, want)
		}
	}
}

func TestUnexpectedSuccessIsRetainedAndAnUnreadable201IsDelivered(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	c := testClient(t, f, nil)
	for _, body := range []string{"not json", `{"logEventId":""}`, `{"logEventId":7}`, `{"logEventId":"a b"}`, `[]`, `{"logEventId":"` + strings.Repeat("x", 600) + `"}`} {
		f.set(func() { f.body = body })
		res := c.Send(context.Background(), testEvent(t))
		if res.Disposition != Delivered || res.Status != 201 || res.LogEventID != "" {
			t.Errorf("%.20s: %+v", body, res)
		}
	}
	for _, status := range []int{200, 202, 204} {
		f.set(func() { f.body, f.status = "", status })
		if res := c.Send(context.Background(), testEvent(t)); res.Disposition != Retry || res.Status != status {
			t.Errorf("%d: %+v", status, res)
		}
	}
}

func TestParseLogEventID(t *testing.T) {
	ok := `{"logEventId":"urn:emergency:uid:logid:0123456789abcdef0123456789abcdef:log.example.net"}`
	if id := parseLogEventID([]byte(ok)); id != "urn:emergency:uid:logid:0123456789abcdef0123456789abcdef:log.example.net" {
		t.Errorf("%q", id)
	}
	if id := parseLogEventID([]byte(`{"logEventId":"opaque-id-1"}`)); id != "opaque-id-1" {
		t.Errorf("another service's id: %q", id)
	}
}

func FuzzParseLogEventID(f *testing.F) {
	f.Add(`{"logEventId":"urn:emergency:uid:logid:0123456789abcdef:log.example"}`)
	f.Add(`{"logEventId":"\u0000"}`)
	f.Add(`{"logEventId":null}`)
	f.Fuzz(func(t *testing.T, in string) {
		id := parseLogEventID([]byte(in))
		if id != "" && (!visibleASCII(id, maxIDLen)) {
			t.Fatalf("id %q", id)
		}
	})
}

func TestRedirectIsNeverFollowed(t *testing.T) {
	var hit int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit++ }))
	defer other.Close()
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	f.set(func() { f.redirectTo = other.URL })
	res := testClient(t, f, nil).Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || !errors.Is(res.Err, ErrRedirect) || hit != 0 {
		t.Fatalf("%+v hit %d", res, hit)
	}
}

func TestTimeoutsAndCancellation(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	c := testClient(t, f, func(c *ClientConfig) { c.Timeout = 150 * time.Millisecond })
	c.Send(context.Background(), testEvent(t)) // read Versions
	f.set(func() { f.hang = true })
	start := time.Now()
	res := c.Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || !errors.Is(res.Err, ErrTimeout) || time.Since(start) > time.Second {
		t.Errorf("%+v after %v", res, time.Since(start))
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	res = c.Send(ctx, testEvent(t))
	if res.Disposition != Retry || !errors.Is(res.Err, context.Canceled) {
		t.Errorf("%+v", res)
	}
}

func TestVersionsFailures(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	c := testClient(t, f, nil)
	now := time.Now()
	c.now = func() time.Time { now = now.Add(2 * time.Minute); return now } // each case is past the pause after a failed read
	for name, set := range map[string]func(){
		"server error": func() { f.vStatus = 503 },
		"junk":         func() { f.vStatus = 0; f.vBody = "<html>" },
		"no algorithm": func() { f.vBody = ""; f.algs = []string{"ES256"} },
		"too big":      func() { f.vBody = strings.Repeat(" ", 2*MaxResponse) + `{"versions":[]}` },
	} {
		f.set(set)
		before := f.posts.Load()
		res := c.Send(context.Background(), testEvent(t))
		if res.Disposition != Retry || res.Err == nil || f.posts.Load() != before {
			t.Errorf("%s: %+v (an event must not be posted without a policy)", name, res)
		}
	}
}

func TestOnlySignedAndNoKey(t *testing.T) {
	f := newFake(t, false, "EdDSA").start(false)
	defer f.srv.Close()
	res := testClient(t, f, nil).Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || !errors.Is(res.Err, ErrNoAlgorithm) || f.posts.Load() != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestBoundedResponses(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"versions":[{"major":1,"minor":0,"serviceInfo":{"requiredAlgorithms":["none"]}}]}`)
			return
		}
		w.WriteHeader(201)
		buf := make([]byte, 1<<16)
		for range 1 << 14 { // a gigabyte if it were read
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	defer big.Close()
	c, _ := NewClient(ClientConfig{BaseURL: big.URL, InsecureHTTP: true, Timeout: 2 * time.Second, allowAddr: func(netip.Addr) bool { return true }})
	defer c.Close()
	start := time.Now()
	res := c.Send(context.Background(), testEvent(t))
	if res.Disposition != Delivered || res.LogEventID != "" || time.Since(start) > time.Second {
		t.Errorf("%+v after %v", res, time.Since(start))
	}
}

func TestNewClientRefusals(t *testing.T) {
	for name, cfg := range map[string]ClientConfig{
		"http without the flag": {BaseURL: "http://log.example.net/Logging/v1"},
		"no scheme":             {BaseURL: "log.example.net/Logging/v1"},
		"ftp":                   {BaseURL: "ftp://log.example.net/x"},
		"no host":               {BaseURL: "https:///Logging"},
		"credentials":           {BaseURL: "https://u:p@log.example.net/Logging/v1"}, //nolint:gosec // a refused URL
		"query":                 {BaseURL: "https://log.example.net/Logging/v1?a=b"},
		"fragment":              {BaseURL: "https://log.example.net/Logging/v1#x"},
		"empty":                 {},
		"control character":     {BaseURL: "https://log.example.net/Log\x00ging"},
		"negative timeout":      {BaseURL: "https://log.example.net/x", Timeout: -1},
		"zone address":          {BaseURL: "https://[fe80::1%25eth0]/x"},
	} {
		if _, err := NewClient(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, base := range []string{"https://log.example.net", "https://log.example.net/", "https://log.example.net/Logging/v1/", "https://[2001:db8::1]:8443/Logging/v1"} {
		c, err := NewClient(ClientConfig{BaseURL: base})
		if err != nil {
			t.Errorf("%s: %v", base, err)
			continue
		}
		if strings.HasSuffix(c.base, "/") {
			t.Errorf("%s: base %q", base, c.base)
		}
		c.Close()
	}
	if c, err := NewClient(ClientConfig{BaseURL: "http://log.example.net/x", InsecureHTTP: true}); err != nil {
		t.Errorf("http with the flag: %v", err)
	} else {
		c.Close()
	}
}

func TestTLSIsRequiredAndVerified(t *testing.T) {
	f := newFake(t, true, "none").start(true)
	defer f.srv.Close()
	// verified against the CA: delivered
	if res := testClient(t, f, nil).Send(context.Background(), testEvent(t)); res.Disposition != Delivered {
		t.Fatalf("%+v", res)
	}
	// the system's CAs do not know this server: refused, retained
	c, err := NewClient(ClientConfig{BaseURL: f.base(), Timeout: time.Second, allowAddr: func(netip.Addr) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	before := f.posts.Load()
	res := c.Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || !errors.Is(res.Err, ErrTLS) || f.posts.Load() != before {
		t.Errorf("%+v", res)
	}
}

func TestTLS11IsRefused(t *testing.T) {
	f := newFake(t, true, "none")
	f.srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11} //nolint:gosec // a server the client must refuse
	f.start(true)
	defer f.srv.Close()
	res := testClient(t, f, nil).Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || f.posts.Load() != 0 {
		t.Errorf("%+v", res)
	}
}

func TestMutualTLS(t *testing.T) {
	f := newFake(t, true, "none")
	f.srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	f.start(true)
	defer f.srv.Close()
	// without a client certificate the handshake fails
	if res := testClient(t, f, nil).Send(context.Background(), testEvent(t)); res.Disposition != Retry || f.posts.Load() != 0 {
		t.Errorf("without a certificate: %+v", res)
	}
	cc := selfSignedClient(t)
	res := testClient(t, f, func(c *ClientConfig) { c.ClientCertificate = &cc }).Send(context.Background(), testEvent(t))
	if res.Disposition != Delivered {
		t.Errorf("with a certificate: %+v", res)
	}
}

func TestDialRefusesForbiddenAddresses(t *testing.T) {
	f := newFake(t, false, "none").start(false) // on 127.0.0.1
	defer f.srv.Close()
	c, err := NewClient(ClientConfig{BaseURL: f.base(), InsecureHTTP: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	res := c.Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || !errors.Is(res.Err, ErrAddress) || f.versions.Load() != 0 {
		t.Errorf("%+v", res)
	}
	// a name that resolves to a forbidden address (a rebinding answer) is refused too
	c2, _ := NewClient(ClientConfig{BaseURL: "http://log.example.net/Logging/v1", InsecureHTTP: true, Timeout: time.Second})
	defer c2.Close()
	c2.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, nil
	}
	if res := c2.Send(context.Background(), testEvent(t)); res.Disposition != Retry || !errors.Is(res.Err, ErrAddress) {
		t.Errorf("%+v", res)
	}
}

func TestConcurrentSendsAreSafe(t *testing.T) {
	f := newFake(t, false, "EdDSA", "none").start(false)
	defer f.srv.Close()
	s, _ := testSignerFor(t)
	c := testClient(t, f, func(c *ClientConfig) { c.Signer = s })
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i == 20 {
				f.setAlgs("none")
			}
			if res := c.Send(context.Background(), testEvent(t)); res.Disposition != Delivered {
				t.Errorf("%+v", res)
			}
		}()
	}
	wg.Wait()
}

func TestResultAndErrorsCarryNoContent(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	f.set(func() { f.status = 460 })
	res := testClient(t, f, nil).Send(context.Background(), testEvent(t))
	for _, s := range []string{res.Err.Error(), res.String()} {
		if strings.Contains(s, "SECRET") || strings.Contains(s, "INVITE") || strings.Contains(s, "127.0.0.1") {
			t.Errorf("leaks: %s", s)
		}
	}
}

// Against the call generator's Logging Service simulator: OSBC_I3LOG_LAB_URL=http://172.0.0.92:3100/Logging/v1 (its main endpoint, plain HTTP).
func TestLabSimulator(t *testing.T) {
	base := os.Getenv("OSBC_I3LOG_LAB_URL")
	if base == "" {
		t.Skip("set OSBC_I3LOG_LAB_URL to run against the call generator's Logging Service simulator")
	}
	s, _ := testSignerFor(t)
	c, err := NewClient(ClientConfig{BaseURL: base, InsecureHTTP: strings.HasPrefix(base, "http:"), Signer: s, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	body, _ := NewBody("INVITE sip:911@x SIP/2.0\r\n")
	cm := common()
	evs := map[string]func() (*Event, error){
		"CallSignalingMessage": func() (*Event, error) { return NewCallSignalingMessage(cm, Incoming, body) },
		"CallStart":            func() (*Event, error) { return NewCallStart(cm, Incoming, "") },
		"LostQuery": func() (*Event, error) {
			return NewLostQuery(cm, Outgoing, "urn:emergency:uid:queryid:abc1234567:x.example", body)
		},
		"Route":    func() (*Event, error) { return NewRoute(cm, "sip:911@trunk.example.net", "lost-mapped") },
		"MediaEnd": func() (*Event, error) { return NewMediaEnd(cm, "audio0") },
	}
	for name, mk := range evs {
		e, err := mk()
		if err != nil {
			t.Fatal(err)
		}
		if res := c.Send(context.Background(), e); res.Disposition != Delivered {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestAFailedVersionsReadIsNotRepeatedOnEverySend(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	f.set(func() { f.vStatus = 503 })
	c := testClient(t, f, nil)
	for range 5 {
		if res := c.Send(context.Background(), testEvent(t)); res.Disposition != Retry {
			t.Fatalf("%+v", res)
		}
	}
	if f.versions.Load() != 1 {
		t.Errorf("Versions read %d times", f.versions.Load())
	}
}

func TestRetryAfterCannotOverflow(t *testing.T) {
	if got := parseRetryAfter("9223372036854775807"); got != time.Hour {
		t.Errorf("%v", got)
	}
}

func TestAZeroOrExpiredSignerIsNotUsed(t *testing.T) {
	if _, err := Encode(testEvent(t), AlgEdDSA, &Signer{}); err == nil {
		t.Error("a zero signer signed")
	}
	f := newFake(t, false, "EdDSA", "none").start(false)
	defer f.srv.Close()
	s, _ := testSignerFor(t)
	c := testClient(t, f, func(c *ClientConfig) { c.Signer = s })
	c.now = func() time.Time { return s.NotAfter().Add(time.Hour) }
	if res := c.Send(context.Background(), testEvent(t)); res.Algorithm != AlgNone || res.Disposition != Delivered {
		t.Errorf("%+v", res)
	}
}

func TestRequireSignedNeverSendsUnsigned(t *testing.T) {
	if _, err := NewClient(ClientConfig{BaseURL: "https://log.example.net/x", RequireSigned: true}); err == nil {
		t.Error("require signing without a key was accepted")
	}
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	s, _ := testSignerFor(t)
	c := testClient(t, f, func(c *ClientConfig) { c.Signer, c.RequireSigned = s, true })
	res := c.Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || !errors.Is(res.Err, ErrNoAlgorithm) || f.posts.Load() != 0 {
		t.Fatalf("Versions says none: %+v posts %d", res, f.posts.Load())
	}
	// a service that accepts both gets a signed event
	f2 := newFake(t, false, "EdDSA", "none").start(false)
	defer f2.srv.Close()
	c2 := testClient(t, f2, func(c *ClientConfig) { c.Signer, c.RequireSigned = s, true })
	if res := c2.Send(context.Background(), testEvent(t)); res.Disposition != Delivered || res.Algorithm != AlgEdDSA {
		t.Fatalf("%+v", res)
	}
	// the key expires: nothing is sent, not even unsigned
	c2.now = func() time.Time { return s.NotAfter().Add(time.Hour) }
	before := f2.posts.Load()
	res = c2.Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || !errors.Is(res.Err, ErrNoAlgorithm) || f2.posts.Load() != before {
		t.Fatalf("expired key: %+v", res)
	}
	// a 438 followed by a Versions answer of none cannot make it send unsigned either
	f3 := newFake(t, false, "EdDSA").start(false)
	defer f3.srv.Close()
	c3 := testClient(t, f3, func(c *ClientConfig) { c.Signer, c.RequireSigned = s, true })
	if res := c3.Send(context.Background(), testEvent(t)); res.Disposition != Delivered {
		t.Fatal(res)
	}
	f3.setAlgs("none")
	before = f3.posts.Load()
	f3.set(func() { f3.status = 438 })
	res = c3.Send(context.Background(), testEvent(t))
	if res.Disposition != Retry || f3.posts.Load() != before+1 {
		t.Fatalf("438 then none: %+v posts %d", res, f3.posts.Load()-before)
	}
	for _, e := range f3.events() {
		_ = e
	}
}

func TestAForcedVersionsReadIsThrottledToo(t *testing.T) {
	f := newFake(t, false, "none").start(false)
	defer f.srv.Close()
	c := testClient(t, f, nil)
	if res := c.Send(context.Background(), testEvent(t)); res.Disposition != Delivered {
		t.Fatal(res)
	}
	f.set(func() { f.status = 438; f.vStatus = 503 })
	c.Send(context.Background(), testEvent(t)) // 438, forced read fails
	reads := f.versions.Load()
	for range 5 {
		res := c.Send(context.Background(), testEvent(t))
		if res.Disposition != Retry {
			t.Fatalf("%+v", res)
		}
	}
	if f.versions.Load() != reads {
		t.Errorf("Versions read %d more times within the pause", f.versions.Load()-reads)
	}
}
