// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A server that accepts and never completes the TLS handshake must not keep the connection: the transport dials on without the request.
func TestAStalledHandshakeIsGivenUp(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	closed := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.Copy(io.Discard, c) // returns when the client closes
		closed <- struct{}{}
	}()
	r := newRouter(t, Config{Servers: []string{"https://" + ln.Addr().String()}, Trunks: testTrunks, ServerTimeout: 100 * time.Millisecond})
	want(t, route(r, "1"), "", ReasonTimeout, SourceNone)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("the connection is still open")
	}
}

func TestNewRefusesNegativeValues(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"server timeout": func(c *Config) { c.ServerTimeout = -1 },
		"total timeout":  func(c *Config) { c.TotalTimeout = -1 },
		"probe interval": func(c *Config) { c.ProbeInterval = -1 },
		"max cache":      func(c *Config) { c.MaxCache = -1 },
		"breaker":        func(c *Config) { c.BreakerFailures = -1 },
		"in flight":      func(c *Config) { c.MaxInFlight = -1 },
		"entries":        func(c *Config) { c.CacheEntries = -1 },
	} {
		c := Config{Servers: []string{"https://ecrf.example.com"}, Trunks: testTrunks}
		mut(&c)
		if r, err := New(c); err == nil {
			r.Close()
			t.Errorf("%s accepted", name)
		}
	}
}

// A server cut short by the total budget had no fair chance: only one that used its whole time is charged.
func TestTheBudgetDoesNotTripTheNextBreaker(t *testing.T) {
	a, b := newFake(t, true), newFake(t, true)
	a.mode.Store("hung")
	b.mode.Store("hung")
	cfg := testConfig(a, b)
	cfg.ServerTimeout, cfg.TotalTimeout = 200*time.Millisecond, 350*time.Millisecond
	cfg.BreakerFailures = 1
	cfg.ProbeInterval = time.Hour
	r := newRouter(t, cfg)
	want(t, route(r, "1"), "", ReasonTimeout, SourceNone)
	waitUnavailable(t, r, 1)
	time.Sleep(300 * time.Millisecond) // long enough for a second probe to have failed
	if n := r.Unavailable(); n != 1 || b.hits.Load() != 1 {
		t.Fatalf("%d unavailable, second asked %d times", n, b.hits.Load())
	}
}

func TestExtractBase64AndUnreadableParts(t *testing.T) {
	part := func(ct, body string) Message {
		return Message{ContentType: "multipart/mixed; boundary=b",
			Body: []byte("--b\r\nContent-Type: " + ct + "\r\nContent-Transfer-Encoding: base64\r\n\r\n" + body + "\r\n--b--\r\n")}
	}
	e, err := Extract(part("application/pidf+xml", base64.StdEncoding.EncodeToString([]byte(pointAt("55")))))
	if err != nil || e.Location == nil || !strings.Contains(e.Location.xml, "55 1") {
		t.Fatalf("base64 location not read: %v", err)
	}
	if _, err := Extract(part("application/pidf+xml", "!!!!")); !errors.Is(err, ErrBadLocation) {
		t.Fatalf("broken base64: %v", err)
	}
	m := Message{ContentType: "multipart/mixed; boundary=b",
		Body: []byte("--b\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nx\r\n--b--\r\n")}
	if _, err := Extract(m); err != nil {
		t.Fatalf("another body made the location bad: %v", err)
	}
}

func TestAnUnknownShapeIsPassedOver(t *testing.T) {
	l, err := ParsePIDFLO(pidf(`<gs:Blob/>` + point2D))
	if err != nil || !strings.Contains(l.xml, "42.47") {
		t.Fatal(err)
	}
}

func TestForbiddenTranslatedAddresses(t *testing.T) {
	for _, s := range []string{"::ffff:0:127.0.0.1", "::ffff:0:169.254.169.254", "64:ff9b:1::7f00:1"} {
		if !forbiddenAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
}
