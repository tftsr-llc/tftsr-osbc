// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// locServer is a location server (a LIS) whose behaviour is switched by mode.
type locServer struct {
	*httptest.Server
	mode    atomic.Value // string
	hits    atomic.Int32
	mu      sync.Mutex
	method  string
	accept  string
	hasAuth bool
	hasBody bool
	release chan struct{}
	gate    chan struct{} // "gate" answers once it is closed
}

func newLocServer(t *testing.T) *locServer {
	l := &locServer{release: make(chan struct{}), gate: make(chan struct{})}
	l.mode.Store("ok")
	l.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		l.mu.Lock()
		l.method, l.accept = r.Method, r.Header.Get("Accept")
		l.hasAuth = r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != ""
		l.hasBody = len(b) > 0
		l.mu.Unlock()
		w.Header().Set("Content-Type", "application/pidf+xml")
		switch l.mode.Load().(string) {
		case "ok":
			_, _ = w.Write(pidf(`<gml:Point ` + srs2 + `><gml:pos>42.47 -91.89</gml:pos></gml:Point>`))
		case "down":
			w.WriteHeader(http.StatusBadGateway)
		case "redirect":
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		case "huge":
			_, _ = w.Write(append(pidf(`<gml:Point `+srs2+`><gml:pos>42.47 -91.89</gml:pos></gml:Point>`), []byte(strings.Repeat(" ", 1<<20))...))
		case "html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(pidf(`<gml:Point ` + srs2 + `><gml:pos>42.47 -91.89</gml:pos></gml:Point>`))
		case "garbage":
			_, _ = io.WriteString(w, "\x00\x01 not xml")
		case "doctype":
			_, _ = io.WriteString(w, `<?xml version="1.0"?><!DOCTYPE presence [<!ENTITY x "y">]>`+string(pidf(`<gml:Point `+srs2+`><gml:pos>42.47 -91.89</gml:pos></gml:Point>`)))
		case "nolocation":
			_, _ = w.Write(pidf(``))
		case "gate":
			<-l.gate
			_, _ = w.Write(pidf(`<gml:Point ` + srs2 + `><gml:pos>42.47 -91.89</gml:pos></gml:Point>`))
		case "slow":
			select {
			case <-r.Context().Done():
			case <-l.release:
			}
		}
	}))
	t.Cleanup(func() { close(l.release); l.Close() })
	return l
}

func (l *locServer) host() string { u, _ := url.Parse(l.URL); return u.Host }

func (l *locServer) ref(path string) string { return "<" + l.URL + path + ">" }

// derefConfig is testConfig with the location server's host allowed and its certificate trusted.
func derefConfig(f *fake, l *locServer, hosts ...string) Config {
	c := testConfig(f)
	c.RootCAs.AddCert(l.Certificate())
	c.DereferenceHosts = hosts
	return c
}

func byRef(geolocation ...string) Query {
	return Query{Service: "urn:service:sos", CallID: "c1", IncidentTrackingID: "i1", Message: Message{Geolocation: geolocation}}
}

func TestALocationByReferenceOfAnAllowedHostRoutesTheCall(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	r := newRouter(t, derefConfig(f, l, l.host()))
	want(t, r.Route(context.Background(), byRef(l.ref("/loc/1"))), "psap-a", ReasonRouted, SourceServer)
	if l.hits.Load() != 1 || !strings.Contains(f.last, "42.47") {
		t.Fatalf("location server hit %d times; query %q", l.hits.Load(), f.last)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.method != http.MethodGet || !strings.Contains(l.accept, "application/pidf+xml") || l.hasAuth || l.hasBody {
		t.Fatalf("the request was %s accept %q credentials %v body %v", l.method, l.accept, l.hasAuth, l.hasBody)
	}
}

func TestALocationByReferenceOfAHostThatIsNotAllowedIsNeverFetched(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	other := newLocServer(t)
	for name, hosts := range map[string][]string{"no list": nil, "another host": {other.host()}} {
		r := newRouter(t, derefConfig(f, l, hosts...))
		want(t, r.Route(context.Background(), byRef(l.ref("/loc/1"))), "", ReasonByReference, SourceNone)
		if l.hits.Load() != 0 || f.hits.Load() != 0 {
			t.Fatalf("%s: location server hit %d times, ECRF %d", name, l.hits.Load(), f.hits.Load())
		}
	}
}

func TestOnlyAnHTTPSReferenceWithNoCredentialsOfTheAllowedHostAndPortIsFetched(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	u, _ := url.Parse(l.URL)
	r := newRouter(t, derefConfig(f, l, strings.ToUpper(u.Hostname())+":"+u.Port())) // a host is compared without regard to case
	for name, ref := range map[string]string{
		"http":        "<http://" + l.host() + "/loc>",
		"sip":         "<sip:loc@" + u.Hostname() + ">",
		"credentials": "<https://user:pw@" + l.host() + "/loc>",
		"other port":  "<https://" + u.Hostname() + ":9/loc>",
		"no port":     "<https://" + u.Hostname() + "/loc>",
		"suffix":      "<https://" + l.host() + ".evil.example/loc>",
		"prefix":      "<https://evil." + l.host() + "/loc>",
		"fragment":    "<" + l.URL + "/loc#x>",
	} {
		want(t, r.Route(context.Background(), byRef(ref)), "", ReasonByReference, SourceNone)
		if l.hits.Load() != 0 {
			t.Fatalf("%s: fetched", name)
		}
	}
	want(t, r.Route(context.Background(), byRef(l.ref("/loc"))), "psap-a", ReasonRouted, SourceServer)
}

func TestALocationByValueIsUsedAndNothingIsFetched(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	r := newRouter(t, derefConfig(f, l, l.host()))
	q := byRef(l.ref("/loc"), "<geo:1,1>")
	want(t, r.Route(context.Background(), q), "psap-a", ReasonRouted, SourceServer)
	if l.hits.Load() != 0 {
		t.Fatal("fetched although the request carries the location")
	}
}

func TestALocationServerThatFailsOrAnswersBadlyEndsInTheDefaultTrunk(t *testing.T) {
	for mode, reason := range map[string]Reason{
		"down": ReasonUnreachable, "redirect": ReasonRedirect, "huge": ReasonBadLocation, "html": ReasonBadLocation,
		"garbage": ReasonBadLocation, "doctype": ReasonBadLocation, "nolocation": ReasonBadLocation, "slow": ReasonTimeout,
	} {
		t.Run(mode, func(t *testing.T) {
			f, l := newFake(t, true), newLocServer(t)
			l.mode.Store(mode)
			r := newRouter(t, derefConfig(f, l, l.host()))
			started := time.Now()
			want(t, r.Route(context.Background(), byRef(l.ref("/loc"))), "", reason, SourceNone)
			if f.hits.Load() != 0 {
				t.Fatal("the ECRF was asked without a location")
			}
			if time.Since(started) > time.Second {
				t.Fatalf("took %s", time.Since(started))
			}
		})
	}
}

func TestTheFetchAndTheQueryShareOneBudget(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	c := derefConfig(f, l, l.host())
	c.TotalTimeout, c.ServerTimeout = 300*time.Millisecond, 250*time.Millisecond
	r := newRouter(t, c)
	l.mode.Store("slow")
	started := time.Now()
	want(t, r.Route(context.Background(), byRef(l.ref("/loc"))), "", ReasonTimeout, SourceNone)
	if time.Since(started) > 450*time.Millisecond {
		t.Fatalf("took %s", time.Since(started))
	}
}

func TestALocationServerNotTrustedIsNotFetched(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	c := testConfig(f)
	c.RootCAs = x509.NewCertPool() // the location server's certificate is not among the roots
	c.DereferenceHosts = []string{l.host()}
	r := newRouter(t, c)
	want(t, r.Route(context.Background(), byRef(l.ref("/loc"))), "", ReasonUnreachable, SourceNone)
	if l.hits.Load() != 0 {
		t.Fatal("the request was sent over a connection that was not verified")
	}
}

func TestAnAllowedHostThatIsAnAddressNeverDialledIsRefused(t *testing.T) {
	f := newFake(t, true)
	c := testConfig(f)
	c.Servers = []string{"https://lost.example.com/lost"} // never dialled here
	c.DereferenceHosts = []string{"169.254.169.254:443", "[::1]:443", "127.0.0.1:443"}
	r, err := New(c) // the real address check, not the test's
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	for _, h := range c.DereferenceHosts {
		started := time.Now()
		want(t, r.Route(context.Background(), byRef("<https://"+h+"/loc>")), "", ReasonUnreachable, SourceNone)
		if time.Since(started) > time.Second {
			t.Fatalf("%s took %s", h, time.Since(started))
		}
	}
}

func TestTooManyFetchesAtOnceGoToTheDefaultTrunkAndLeaveTheQueriesTheirPlaces(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	c := derefConfig(f, l, l.host())
	c.MaxFetches = 2
	r := newRouter(t, c)
	l.mode.Store("slow")
	done := make(chan Decision, 2)
	for _, p := range []string{"/a", "/b"} {
		go func() { done <- r.Route(context.Background(), byRef(l.ref(p))) }()
	}
	deadline := time.Now().Add(time.Second)
	for l.hits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	want(t, r.Route(context.Background(), byRef(l.ref("/c"))), "", ReasonOverload, SourceNone)
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer) // a location by value still has its place
	<-done
	<-done
}

func TestCallsWithTheSameReferenceShareOneFetch(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	r := newRouter(t, derefConfig(f, l, l.host()))
	l.mode.Store("gate")
	const n = 20
	out := make(chan Decision, n)
	for range n {
		go func() { out <- r.Route(context.Background(), byRef(l.ref("/same"))) }()
	}
	time.Sleep(100 * time.Millisecond)
	close(l.gate)
	for range n {
		want(t, <-out, "psap-a", ReasonRouted, SourceServer)
	}
	if l.hits.Load() != 1 {
		t.Fatalf("%d fetches for one reference", l.hits.Load())
	}
}

func TestTheFetchLeavesTheQueryItsTime(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	c := derefConfig(f, l, l.host())
	c.TotalTimeout, c.ServerTimeout = 400*time.Millisecond, 400*time.Millisecond
	r := newRouter(t, c)
	l.mode.Store("slow")
	started := time.Now()
	want(t, r.Route(context.Background(), byRef(l.ref("/loc"))), "", ReasonTimeout, SourceNone)
	if took := time.Since(started); took > 300*time.Millisecond {
		t.Fatalf("the fetch took %s: more than half of the total", took)
	}
}

func TestAHostIsComparedInOneForm(t *testing.T) {
	f := newFake(t, true)
	c := testConfig(f)
	c.DereferenceHosts = []string{"[2001:DB8:0:0::1]:443", "Lis.Example.COM:443"}
	r := newRouter(t, c)
	for _, ref := range []string{"https://[2001:db8::1]:443/x", "https://[2001:0db8:0::1]:443/x", "https://lis.example.com:443/x"} {
		if _, ok := r.derefTarget(References{ref}); !ok {
			t.Errorf("%s is not allowed", ref)
		}
	}
	for _, ref := range []string{"https://[2001:db8::2]:443/x", "https://lis.example.com./x", "https://[::ffff:192.0.2.1]:443/x"} {
		if _, ok := r.derefTarget(References{ref}); ok {
			t.Errorf("%s is allowed", ref)
		}
	}
}

func TestOnlyTheFirstAllowedReferenceIsFetched(t *testing.T) {
	f, l := newFake(t, true), newLocServer(t)
	r := newRouter(t, derefConfig(f, l, l.host()))
	l.mode.Store("down")
	want(t, r.Route(context.Background(), byRef("<https://other.example/x>", l.ref("/a"), l.ref("/b"))), "", ReasonUnreachable, SourceNone)
	if l.hits.Load() != 1 {
		t.Fatalf("%d fetches", l.hits.Load())
	}
}

func TestDereferenceHostsAreChecked(t *testing.T) {
	f := newFake(t, true)
	for _, h := range []string{"", "https://x.example", "x.example/loc", "x.example:0", "x.example:99999", "*.example", "user@x.example", "x example", "x.example:"} {
		c := testConfig(f)
		c.DereferenceHosts = []string{h}
		if _, err := New(c); err == nil {
			t.Errorf("%q accepted", h)
		}
	}
}
