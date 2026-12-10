// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func linear(tag, attrs, body string) string {
	return `<gml:Polygon ` + attrs + `><gml:exterior><gml:LinearRing><gml:` + tag + `>` + body + `</gml:` + tag + `></gml:LinearRing></gml:exterior></gml:Polygon>`
}

// A position is only read with a reference system that says its axes and their number (RFC 5491).
func TestShapesNeedTheirReferenceSystem(t *testing.T) {
	threeD := "42 41 5 43 41 5 43 40 5 42 41 5" // plausible as pairs too
	flat := "42 -91 43 -91 43 -90 42 -91"
	refused := map[string]string{
		"point without":           `<gml:Point><gml:pos>42 -91</gml:pos></gml:Point>`,
		"circle without":          `<gs:Circle><gml:pos>42 -91</gml:pos><gs:radius ` + metres + `>5</gs:radius></gs:Circle>`,
		"polygon without":         linear("posList", "", threeD),
		"3d without, dimension 3": linear("posList", `srsDimension="3"`, threeD),
		"dimension 3 under 4326":  linear("posList", srs2+` srsDimension="3"`, threeD),
		"dimension on the list":   `<gml:Polygon ` + srs2 + `><gml:exterior><gml:LinearRing><gml:posList srsDimension="3">` + threeD + `</gml:posList></gml:LinearRing></gml:exterior></gml:Polygon>`,
		"dimension 2 under 4979":  linear("posList", srs3+` srsDimension="2"`, threeD),
		"count does not divide":   linear("posList", srs3, flat),
		"odd count":               linear("posList", srs2, flat+" 42"),
		"another system inside":   `<gml:Point ` + srs2 + `><gml:pos srsName="urn:ogc:def:crs:EPSG::3857">1 1</gml:pos></gml:Point>`,
		"short form":              `<gml:Point srsName="EPSG:4326"><gml:pos>42 -91</gml:pos></gml:Point>`,
		"versioned urn":           `<gml:Point srsName="urn:ogc:def:crs:EPSG:6.6:4326"><gml:pos>42 -91</gml:pos></gml:Point>`,
		"legacy gml url":          `<gml:Point srsName="http://www.opengis.net/gml/srs/epsg.xml#4326"><gml:pos>42 -91</gml:pos></gml:Point>`,
	}
	for name, in := range refused {
		if l, err := ParsePIDFLO(pidf(in)); err == nil {
			t.Errorf("%s accepted: %q", name, l.xml)
		}
	}
	for name, in := range map[string]string{
		"def/crs form": `<gml:Point srsName="http://www.opengis.net/def/crs/EPSG/0/4326"><gml:pos>42 -91</gml:pos></gml:Point>`,
		"3d list":      linear("posList", srs3+` srsDimension="3"`, threeD),
		"2d list":      linear("posList", srs2+` srsDimension="2"`, flat),
	} {
		if _, err := ParsePIDFLO(pidf(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Locations a caller crafts to make the ECRF fail or stall must not take the ECRF away from other callers.
func TestHostileQueriesDoNotOpenTheBreaker(t *testing.T) {
	for _, mode := range []string{"hostile-internalError", "hostile-slow", "hostile-garbage"} {
		t.Run(mode, func(t *testing.T) {
			f := newFake(t, true)
			f.mode.Store(mode)
			cfg := testConfig(f)
			cfg.BreakerFailures = 2
			cfg.ProbeInterval = time.Hour // a breaker that opened stays open
			r := newRouter(t, cfg)
			var wg sync.WaitGroup
			for range 10 {
				wg.Go(func() { route(r, "66") })
				wg.Wait()
			}
			time.Sleep(100 * time.Millisecond)
			if n := r.Unavailable(); n != 0 {
				t.Fatalf("%d unavailable", n)
			}
			want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
		})
	}
}

func TestAHungServerOpensTheBreaker(t *testing.T) {
	f := newFake(t, true)
	f.mode.Store("hung")
	cfg := testConfig(f)
	cfg.BreakerFailures = 1
	r := newRouter(t, cfg)
	route(r, "1")
	waitUnavailable(t, r, 1)
}

func TestIdenticalQueriesShareOneRequest(t *testing.T) {
	f := newFake(t, true)
	f.mode.Store("block")
	cfg := testConfig(f)
	cfg.MaxInFlight = 1
	cfg.ServerTimeout, cfg.TotalTimeout = 5*time.Second, 5*time.Second
	r := newRouter(t, cfg)

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	first := make(chan Decision, 1)
	go func() { first <- r.Route(firstCtx, query("1")) }()
	for f.hits.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	rest := make(chan Decision, 20)
	for range 20 {
		go func() { rest <- route(r, "1") }()
	}
	// a waiter keeps its own deadline
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	want(t, r.Route(short, query("1")), "", ReasonTimeout, SourceNone)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %v", d)
	}
	// and the first caller giving up does not end the request the others wait for
	cancelFirst()
	want(t, <-first, "", ReasonTimeout, SourceNone)
	time.Sleep(100 * time.Millisecond)
	f.release <- struct{}{}
	for range 20 {
		d := <-rest
		if trunk, _ := d.Trunk(); trunk != "psap-a" {
			t.Fatalf("%v", d.Reason())
		}
	}
	if f.hits.Load() != 1 {
		t.Fatalf("%d requests", f.hits.Load())
	}
}

func TestTheDefaultCapCarriesTheCallTarget(t *testing.T) {
	r := newRouter(t, Config{Servers: []string{"https://ecrf.example.com"}, Trunks: testTrunks})
	if n := cap(r.inFlight); n < 6000 {
		t.Fatalf("%d", n)
	}
}

func TestForbiddenTunnelledAddresses(t *testing.T) {
	for _, s := range []string{
		"2002:7f00:1::1", "2002:a9fe:a9fe::1", // 6to4 of 127.0.0.1 and the metadata address
		"2001:0:7f00:1::f7f7:f7f7",  // Teredo with a loopback server
		"2001:0:808:808::80ff:fffe", // Teredo with a loopback client (inverted)
	} {
		if !forbiddenAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"2002:a00:1::1", "2001:0:808:808::f7f7:f7f7", "2001:db8::1"} {
		if forbiddenAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s refused", s)
		}
	}
}

func TestJSONHoldsNoLocation(t *testing.T) {
	body := pidf(civic)
	m := Message{Geolocation: []string{"<geo:42.5,-91.5>"}, ContentType: "application/pidf+xml", Body: body}
	e, err := Extract(Message{Geolocation: []string{"<https://lis.example.com/secret-token>"}, ContentType: "application/pidf+xml", Body: body})
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]any{"message": m, "pointer": &m, "query": Query{Message: m}, "body": m.Body, "geolocation": m.Geolocation,
		"extraction": e, "references": e.References} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"42.5", "secret-token", "2901", base64.StdEncoding.EncodeToString(body)[:40]} {
			if strings.Contains(string(b), secret) {
				t.Errorf("%s: %s", name, b)
				break
			}
		}
	}
}

// An address that can never be dialled is a configuration error, not a call-time one.
func TestNewRefusesUndiallableLiterals(t *testing.T) {
	for _, s := range []string{"https://127.0.0.1/lost", "https://[::1]/lost", "https://169.254.169.254", "https://[::ffff:127.0.0.1]:8443", "https://0.0.0.0"} {
		if r, err := New(Config{Servers: []string{s}, Trunks: testTrunks}); err == nil {
			r.Close()
			t.Errorf("%s accepted", s)
		}
	}
}

// A call that joins a query late must not be sent to the default trunk because that query ran out of the first caller's time.
func TestALateJoinerKeepsItsOwnBudget(t *testing.T) {
	f := newFake(t, true)
	f.mode.Store("slow-first")
	cfg := testConfig(f)
	cfg.ServerTimeout, cfg.TotalTimeout = 400*time.Millisecond, 400*time.Millisecond
	r := newRouter(t, cfg)
	first := make(chan Decision, 1)
	go func() { first <- route(r, "1") }()
	for f.hits.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(250 * time.Millisecond)
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
	want(t, <-first, "", ReasonTimeout, SourceNone)
}

// A panic in a query's goroutine would end the process, and with it every call: it is that query's failure, and frees what it held.
func TestAPanicInAQueryIsContained(t *testing.T) {
	f := newFake(t, true)
	cfg := testConfig(f)
	cfg.MaxInFlight = 1
	r := newRouter(t, cfg)
	now := r.now
	r.now = func() time.Time { panic("boom") } // called by the query's goroutine when it stores the answer
	want(t, route(r, "1"), "", ReasonBadResponse, SourceNone)
	r.now = now
	want(t, route(r, "1"), "psap-a", ReasonRouted, SourceServer)
}
