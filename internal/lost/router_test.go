// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fake is a LoST server whose behaviour is switched by mode.
type fake struct {
	*httptest.Server
	mode    atomic.Value // string
	expires atomic.Value // string
	uri     atomic.Value // string
	hits    atomic.Int32
	probes  atomic.Int32
	mu      sync.Mutex
	last    string
	release chan struct{}
	target  atomic.Int32 // requests that followed the HTTP redirect
}

func newFake(t *testing.T, tlsOn bool) *fake {
	f := &fake{release: make(chan struct{})}
	f.mode.Store("ok")
	f.expires.Store(time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	f.uri.Store("sip:911@psap-a.example.com")
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			f.target.Add(1)
		}
		b, _ := io.ReadAll(r.Body)
		mode := f.mode.Load().(string)
		w.Header().Set("Content-Type", "application/lost+xml;charset=utf-8")
		if strings.Contains(string(b), "<listServices") {
			f.probes.Add(1)
			if mode == "hung" {
				<-r.Context().Done()
				return
			}
			if mode == "down" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = io.WriteString(w, `<listServicesResponse xmlns="urn:ietf:params:xml:ns:lost1"><serviceList/></listServicesResponse>`)
			return
		}
		f.hits.Add(1)
		f.mu.Lock()
		f.last = string(b)
		f.mu.Unlock()
		if bad, ok := strings.CutPrefix(mode, "hostile-"); ok {
			mode = "ok"
			if strings.Contains(string(b), "<gml:pos>66 ") {
				mode = bad
			}
		}
		if mode == "slow-first" {
			mode = "ok"
			if f.hits.Load() == 1 {
				mode = "slow"
			}
		}
		switch mode {
		case "ok":
			_, _ = io.WriteString(w, found(f.expires.Load().(string), f.uri.Load().(string)))
		case "down":
			w.WriteHeader(http.StatusBadGateway)
		case "slow", "hung":
			select {
			case <-r.Context().Done():
			case <-f.release:
			}
		case "block": // answers correctly once released
			<-f.release
			_, _ = io.WriteString(w, found("NO-CACHE", f.uri.Load().(string)))
		case "http-redirect":
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		case "lost-redirect":
			_, _ = io.WriteString(w, `<redirect xmlns="urn:ietf:params:xml:ns:lost1" target="evil.example.com" source="x"/>`)
		case "huge":
			_, _ = io.WriteString(w, found("NO-CACHE", "sip:911@psap-a.example.com")+strings.Repeat(" ", 1<<20))
		case "garbage":
			_, _ = io.WriteString(w, "\x00\x01 not xml")
		case "html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, found("NO-CACHE", "sip:911@psap-a.example.com"))
		case "status500":
			w.WriteHeader(500)
			_, _ = io.WriteString(w, found("NO-CACHE", "sip:911@psap-a.example.com"))
		default: // a LoST error of that name
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `<errors xmlns="urn:ietf:params:xml:ns:lost1" source="x"><`+mode+` message="sip:evil@x"/></errors>`)
		}
	})
	if tlsOn {
		f.Server = httptest.NewTLSServer(h)
	} else {
		f.Server = httptest.NewServer(h)
	}
	t.Cleanup(func() { close(f.release); f.Close() })
	return f
}

var testTrunks = map[string][]string{
	"psap-a": {"sip:911@PSAP-A.example.com"},
	"psap-b": {"sip:911@psap-b.example.com", "sip:alt@psap-b.example.com"},
}

func testConfig(servers ...*fake) Config {
	c := Config{Trunks: testTrunks, RootCAs: x509.NewCertPool(), ServerTimeout: 200 * time.Millisecond, TotalTimeout: 500 * time.Millisecond,
		ProbeInterval: 10 * time.Millisecond}
	for _, s := range servers {
		c.Servers = append(c.Servers, s.URL+"/lost")
		if s.Certificate() != nil {
			c.RootCAs.AddCert(s.Certificate())
		} else {
			c.InsecureHTTP = true
		}
	}
	return c
}

func newRouter(t *testing.T, c Config) *Router {
	c.allowAddr = func(netip.Addr) bool { return true } // the fake server is on loopback
	r, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

func query(lat string) Query {
	return Query{Service: "urn:service:sos", CallID: "c1", IncidentTrackingID: "i1", Message: Message{Geolocation: []string{"<geo:" + lat + ",1>"}}}
}

func route(r *Router, lat string) Decision { return r.Route(context.Background(), query(lat)) }

func want(t *testing.T, d Decision, trunk string, reason Reason, source Source) {
	t.Helper()
	got, ok := d.Trunk()
	if got != trunk || ok != (trunk != "") || d.Reason() != reason || d.Source() != source {
		t.Fatalf("got trunk %q ok %v reason %v source %v; want %q %v %v", got, ok, d.Reason(), d.Source(), trunk, reason, source)
	}
}

func TestRouteMapsTheURI(t *testing.T) {
	f := newFake(t, true)
	r := newRouter(t, testConfig(f))
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
	if !strings.Contains(f.last, `callId="c1"`) || !strings.Contains(f.last, `profile="geodetic-2d"`) {
		t.Fatal(f.last)
	}
	f.uri.Store("sip:alt@psap-b.example.com")
	want(t, route(r, "2"), "psap-b", ReasonRouted, SourceServer)
	for i, u := range []string{"sip:911@evil.example.com", "sip:911@psap-a.example.com.evil.com", "sip:911@psap-a.example.com;maddr=6.6.6.6", "psap-a", "https://psap-a.example.com"} {
		f.uri.Store(u)
		want(t, route(r, "1"+string(rune('0'+i))), "", ReasonUnmappedURI, SourceServer)
	}
}

func TestRouteWithoutAQuery(t *testing.T) {
	f := newFake(t, true)
	r := newRouter(t, testConfig(f))
	ctx := context.Background()
	for _, c := range []struct {
		q    Query
		want Reason
	}{
		{Query{Service: "urn:service:sos"}, ReasonNoLocation},
		{Query{Service: "urn:service:sos", Message: Message{Geolocation: []string{"<https://lis.example.com/x>"}}}, ReasonByReference},
		{Query{Service: "urn:service:sos", Message: Message{Geolocation: []string{"<geo:99,1>"}}}, ReasonBadLocation},
		{Query{Service: "urn:service:sos", Message: Message{Geolocation: []string{"<geo:9,1>"}, GeolocationRouting: "no"}}, ReasonRoutingNotAllowed},
		{Query{Service: "sip:911@x", Message: Message{Geolocation: []string{"<geo:9,1>"}}}, ReasonBadService},
	} {
		want(t, r.Route(ctx, c.q), "", c.want, SourceNone)
	}
	if f.hits.Load() != 0 {
		t.Fatalf("%d queries sent", f.hits.Load())
	}
}

func TestServerBehaviours(t *testing.T) {
	for mode, reason := range map[string]Reason{
		"down": ReasonUnreachable, "slow": ReasonTimeout, "http-redirect": ReasonRedirect, "lost-redirect": ReasonRedirect, "huge": ReasonBadResponse,
		"garbage": ReasonBadResponse, "html": ReasonBadResponse, "status500": ReasonUnreachable, "internalError": ReasonServerError, "notFound": ReasonRejected,
	} {
		t.Run(mode, func(t *testing.T) {
			f := newFake(t, true)
			f.mode.Store(mode)
			r := newRouter(t, testConfig(f))
			start := time.Now()
			want(t, route(r, "1"), "", reason, SourceNone)
			if d := time.Since(start); d > time.Second {
				t.Fatalf("took %v", d)
			}
			if f.target.Load() != 0 {
				t.Fatal("followed an HTTP redirect")
			}
		})
	}
}

func TestFailover(t *testing.T) {
	for _, mode := range []string{"down", "slow", "http-redirect", "lost-redirect", "garbage", "internalError"} {
		t.Run(mode, func(t *testing.T) {
			bad, good := newFake(t, true), newFake(t, true)
			bad.mode.Store(mode)
			r := newRouter(t, testConfig(bad, good))
			want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
		})
	}
	t.Run("an authoritative answer is final", func(t *testing.T) {
		bad, good := newFake(t, true), newFake(t, true)
		bad.mode.Store("notFound")
		r := newRouter(t, testConfig(bad, good))
		want(t, route(r, "1"), "", ReasonRejected, SourceNone)
		if good.hits.Load() != 0 {
			t.Fatal("second server asked")
		}
	})
}

func TestTotalBudget(t *testing.T) {
	a, b, c := newFake(t, true), newFake(t, true), newFake(t, true)
	for _, f := range []*fake{a, b, c} {
		f.mode.Store("slow")
	}
	cfg := testConfig(a, b, c)
	cfg.TotalTimeout = 300 * time.Millisecond
	r := newRouter(t, cfg)
	start := time.Now()
	want(t, route(r, "1"), "", ReasonTimeout, SourceNone)
	if d := time.Since(start); d > 450*time.Millisecond || c.hits.Load() != 0 {
		t.Fatalf("took %v, third asked %d", d, c.hits.Load())
	}
	// the caller's context bounds it too
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start = time.Now()
	want(t, r.Route(ctx, query("2")), "", ReasonTimeout, SourceNone)
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Fatalf("took %v", d)
	}
}

// A per-server timeout as long as the total budget (timeout_ms up to 1500 against 1.5 s) would leave a second server no time: with more than one server it
// is capped at two thirds of the budget. One server keeps the whole of it.
func TestALongServerTimeoutStillLeavesTimeForASecondServer(t *testing.T) {
	bad, good := newFake(t, true), newFake(t, true)
	bad.mode.Store("slow")
	cfg := testConfig(bad, good)
	cfg.ServerTimeout, cfg.TotalTimeout = 600*time.Millisecond, 600*time.Millisecond
	want(t, route(newRouter(t, cfg), "1"), "psap-a", ReasonRouted, SourceServer)

	one := testConfig(newFake(t, true))
	one.ServerTimeout, one.TotalTimeout = 600*time.Millisecond, 600*time.Millisecond
	if r := newRouter(t, one); r.serverTimeout != 600*time.Millisecond {
		t.Errorf("one server has %v of 600ms", r.serverTimeout)
	}
}

type clock struct{ ns atomic.Int64 }

func (c *clock) now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *clock) advance(d time.Duration) { c.ns.Add(int64(d)) }
func fakeClock(r *Router) *clock {
	c := &clock{}
	c.ns.Store(time.Now().UnixNano())
	r.now = c.now
	return c
}

func TestCache(t *testing.T) {
	f := newFake(t, true)
	cfg := testConfig(f)
	cfg.MaxStale = time.Hour
	cfg.BreakerFailures = 1000
	r := newRouter(t, cfg)
	clk := fakeClock(r)
	f.expires.Store(clk.now().Add(time.Minute).UTC().Format(time.RFC3339))

	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
	q := query("1")
	q.CallID, q.IncidentTrackingID = "other", "other"
	want(t, r.Route(context.Background(), q), "psap-a", ReasonRouted, SourceCache)
	want(t, route(r, "2"), "psap-a", ReasonRouted, SourceServer) // another location
	q = query("1")
	q.Service = "urn:service:sos.fire"
	want(t, r.Route(context.Background(), q), "psap-a", ReasonRouted, SourceServer) // another service
	if f.hits.Load() != 3 {
		t.Fatalf("%d queries", f.hits.Load())
	}

	// expired, server down: bounded stale use
	clk.advance(2 * time.Minute)
	f.mode.Store("down")
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceStale)
	f.mode.Store("lost-redirect")
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceStale)
	clk.advance(time.Hour)
	want(t, route(r, "1"), "", ReasonRedirect, SourceNone)
}

func TestAuthoritativeErrorDropsTheStaleEntry(t *testing.T) {
	f := newFake(t, true)
	cfg := testConfig(f)
	cfg.MaxStale = time.Hour
	r := newRouter(t, cfg)
	clk := fakeClock(r)
	f.expires.Store(clk.now().Add(time.Minute).UTC().Format(time.RFC3339))
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
	clk.advance(2 * time.Minute)
	f.mode.Store("notFound")
	want(t, route(r, "1"), "", ReasonRejected, SourceNone)
	f.mode.Store("down")
	want(t, route(r, "1"), "", ReasonUnreachable, SourceNone)
}

func TestNoCacheAndNoExpiration(t *testing.T) {
	f := newFake(t, true)
	cfg := testConfig(f)
	cfg.MaxCache = 10 * time.Minute
	cfg.MaxStale = time.Minute
	r := newRouter(t, cfg)
	clk := fakeClock(r)
	f.expires.Store("NO-CACHE")
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
	f.mode.Store("down")
	want(t, route(r, "1"), "", ReasonUnreachable, SourceNone)
	for _, exp := range []string{"NO-EXPIRATION", clk.now().Add(1000 * time.Hour).UTC().Format(time.RFC3339)} {
		f.mode.Store("ok")
		f.expires.Store(exp)
		clk.advance(24 * time.Hour)
		want(t, route(r, "2"), "psap-a", ReasonRouted, SourceServer)
		want(t, route(r, "2"), "psap-a", ReasonRouted, SourceCache)
		clk.advance(11 * time.Minute) // past the cap, inside the stale bound
		want(t, route(r, "2"), "psap-a", ReasonRouted, SourceServer)
	}
}

func TestCacheIsBounded(t *testing.T) {
	f := newFake(t, true)
	cfg := testConfig(f)
	cfg.CacheEntries = 2
	r := newRouter(t, cfg)
	for _, lat := range []string{"1", "2", "1", "3"} { // 2 is the least recently used
		route(r, lat)
	}
	if n := r.cache.len(); n != 2 {
		t.Fatalf("%d entries", n)
	}
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceCache)
	want(t, route(r, "2"), "psap-a", ReasonRouted, SourceServer)
}

func waitUnavailable(t *testing.T, r *Router, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.Unavailable() != n {
		if time.Now().After(deadline) {
			t.Fatalf("%d servers unavailable, want %d", r.Unavailable(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestBreakerAndProbe(t *testing.T) {
	bad, good := newFake(t, true), newFake(t, true)
	bad.mode.Store("down")
	cfg := testConfig(bad, good)
	cfg.BreakerFailures = 2
	r := newRouter(t, cfg)
	good.expires.Store("NO-CACHE")
	for range 2 {
		want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
	}
	waitUnavailable(t, r, 1)
	for range 3 {
		want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
	}
	if bad.hits.Load() != 2 || r.Unavailable() != 1 {
		t.Fatalf("bad asked %d times, %d unavailable", bad.hits.Load(), r.Unavailable())
	}
	bad.mode.Store("ok")
	waitUnavailable(t, r, 0)
	route(r, "1")
	if bad.hits.Load() != 3 {
		t.Fatalf("bad asked %d times", bad.hits.Load())
	}
}

// A server that answers the probe and is slow with queries is not unreachable to the probe: its queries that timed out must still make calls fail fast,
// one trial query at a time finding out when it is quick again.
func TestASlowServerThatAnswersProbesIsSkipped(t *testing.T) {
	f := newFake(t, true)
	f.mode.Store("slow")
	cfg := testConfig(f)
	cfg.ProbeInterval = 300 * time.Millisecond
	r := newRouter(t, cfg)
	for i := range 3 {
		want(t, route(r, "1"+strconv.Itoa(i)), "", ReasonTimeout, SourceNone)
	}
	if r.Unavailable() != 1 {
		t.Errorf("%d unavailable", r.Unavailable())
	}
	start := time.Now()
	want(t, route(r, "2"), "", ReasonUnreachable, SourceNone)
	if d := time.Since(start); d > 50*time.Millisecond || f.hits.Load() != 3 {
		t.Fatalf("took %v, asked %d times", d, f.hits.Load())
	}
	// after the pause one call tries, and only one
	time.Sleep(cfg.ProbeInterval + 20*time.Millisecond)
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Go(func() { route(r, "3"+strconv.Itoa(i)) })
	}
	wg.Wait()
	if f.hits.Load() != 4 {
		t.Fatalf("asked %d times", f.hits.Load())
	}
	// quick again: the next trial closes it
	f.mode.Store("ok")
	time.Sleep(cfg.ProbeInterval + 20*time.Millisecond)
	want(t, route(r, "4"), "psap-a", ReasonRouted, SourceServer)
	want(t, route(r, "5"), "psap-a", ReasonRouted, SourceServer)
	if r.Unavailable() != 0 {
		t.Errorf("%d unavailable", r.Unavailable())
	}
}

func TestAllBreakersOpen(t *testing.T) {
	f := newFake(t, true)
	f.mode.Store("down")
	cfg := testConfig(f)
	cfg.BreakerFailures = 1
	r := newRouter(t, cfg)
	want(t, route(r, "1"), "", ReasonUnreachable, SourceNone)
	waitUnavailable(t, r, 1)
	want(t, route(r, "1"), "", ReasonUnreachable, SourceNone)
	if f.hits.Load() != 1 {
		t.Fatalf("%d queries", f.hits.Load())
	}
}

func TestInFlightCap(t *testing.T) {
	f := newFake(t, true)
	f.mode.Store("block")
	cfg := testConfig(f)
	cfg.MaxInFlight = 1
	cfg.ServerTimeout, cfg.TotalTimeout = 5*time.Second, 5*time.Second
	r := newRouter(t, cfg)
	done := make(chan Decision)
	go func() { done <- route(r, "1") }()
	for f.hits.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	want(t, route(r, "2"), "", ReasonOverload, SourceNone)
	f.release <- struct{}{}
	want(t, <-done, "psap-a", ReasonRouted, SourceServer)
}

func TestConcurrentRoutes(t *testing.T) {
	a, b := newFake(t, true), newFake(t, true)
	a.mode.Store("down")
	cfg := testConfig(a, b)
	cfg.CacheEntries = 3
	r := newRouter(t, cfg)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() { route(r, string(rune('0'+i%8))) })
	}
	wg.Wait()
}

func TestTLS(t *testing.T) {
	t.Run("unknown authority", func(t *testing.T) {
		f := newFake(t, true)
		cfg := testConfig(f)
		cfg.RootCAs = x509.NewCertPool()
		r := newRouter(t, cfg)
		want(t, route(r, "1"), "", ReasonUnreachable, SourceNone)
		if f.hits.Load() != 0 {
			t.Fatal("query sent over an unverified connection")
		}
	})
	t.Run("client certificate", func(t *testing.T) {
		var seen atomic.Bool
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen.Store(r.TLS.PeerCertificates != nil)
			w.Header().Set("Content-Type", "application/lost+xml")
			_, _ = io.WriteString(w, found("NO-CACHE", "sip:911@psap-a.example.com"))
		}))
		s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
		s.StartTLS()
		defer s.Close()
		pool := x509.NewCertPool()
		pool.AddCert(s.Certificate())
		cert := s.TLS.Certificates[0]
		r := newRouter(t, Config{Servers: []string{s.URL}, Trunks: testTrunks, RootCAs: pool, ClientCertificate: &cert})
		want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
		if !seen.Load() {
			t.Fatal("no client certificate presented")
		}
	})
}

func TestPlaintextOnlyWhenEnabled(t *testing.T) {
	f := newFake(t, false)
	cfg := testConfig(f)
	cfg.InsecureHTTP = false
	if _, err := New(cfg); err == nil {
		t.Fatalf("%v", err)
	}
	cfg.InsecureHTTP = true
	want(t, route(newRouter(t, cfg), "1"), "psap-a", ReasonRouted, SourceServer)
}

func TestNewRefuses(t *testing.T) {
	ok := Config{Servers: []string{"https://ecrf.example.com/lost"}, Trunks: testTrunks}
	if r, err := New(ok); err != nil {
		t.Fatal(err)
	} else {
		r.Close()
	}
	for name, mut := range map[string]func(*Config){
		"no servers":    func(c *Config) { c.Servers = nil },
		"scheme":        func(c *Config) { c.Servers = []string{"ftp://x"} },
		"no host":       func(c *Config) { c.Servers = []string{"https:///lost"} },
		"credentials":   func(c *Config) { c.Servers = []string{"https://u:p@x/lost"} },
		"bad uri":       func(c *Config) { c.Trunks = map[string][]string{"a": {"nope"}} },
		"empty trunk":   func(c *Config) { c.Trunks = map[string][]string{"": {"sip:a@h"}} },
		"duplicate uri": func(c *Config) { c.Trunks = map[string][]string{"a": {"sip:a@h"}, "b": {"SIP:a@H"}} },
	} {
		c := ok
		mut(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestForbiddenAddresses(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "::1", "0.0.0.0", "::", "0.1.2.3", "169.254.169.254", "169.254.1.1", "fe80::1", "224.0.0.1", "ff02::1",
		"255.255.255.255", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "fd00:ec2::254", "100.100.100.200", "168.63.129.16"} {
		if !forbiddenAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"10.0.0.1", "172.0.0.92", "192.168.1.1", "203.0.113.5", "2001:db8::1", "fd12::1"} {
		if forbiddenAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s refused", s)
		}
	}
}

// The address is checked when dialling, and the checked address is the one dialled.
func TestDialChecksTheResolvedAddress(t *testing.T) {
	f := newFake(t, false)
	_, port, _ := strings.Cut(strings.TrimPrefix(f.URL, "http://"), ":")
	cfg := testConfig(f)
	cfg.Servers = []string{"http://ecrf.test:" + port + "/lost"}
	var lookups atomic.Int32
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.resolve = func(context.Context, string) ([]netip.Addr, error) {
		lookups.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	want(t, route(r, "1"), "", ReasonUnreachable, SourceNone)
	if f.hits.Load() != 0 || lookups.Load() != 1 {
		t.Fatalf("hits %d lookups %d", f.hits.Load(), lookups.Load())
	}
	r.allowAddr = func(netip.Addr) bool { return true }
	want(t, route(r, "2"), "psap-a", ReasonRouted, SourceServer)
}

func TestReasonStrings(t *testing.T) {
	seen := map[string]bool{}
	for r := ReasonRouted; r <= ReasonOverload; r++ {
		s := r.String()
		if s == "" || s == "unknown" || seen[s] {
			t.Errorf("reason %d: %q", r, s)
		}
		seen[s] = true
	}
}
