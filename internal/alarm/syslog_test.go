// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func sampleEvent() Event {
	t := time.Date(2026, 12, 1, 12, 30, 0, 123456000, time.UTC)
	return Event{Kind: "raised", Time: t, Alarm: Alarm{Seq: 7, ID: "license.grace", Severity: Critical, Title: "The license has expired", Detail: `ends "2027-03-01"] now`, Raised: t}}
}

func TestAnAlarmIsWrittenAsAnRFC5424Message(t *testing.T) {
	got := string(FormatSyslog(sampleEvent(), "sbc one"))
	want := `<130>1 2026-12-01T12:30:00.123456Z sbc_one osbc-alarm - license.grace [osbc@32473 seq="7" id="license.grace" key="" severity="critical" state="raised"`
	if !strings.HasPrefix(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if !strings.HasSuffix(got, "] license.grace critical raised: The license has expired: ends \"2027-03-01\"] now") && !strings.Contains(got, `detail="ends \"2027-03-01\"\] now"`) {
		t.Errorf("the detail is not escaped: %q", got)
	}
	for kind, state := range map[string]string{"cleared": "cleared", "acked": "acknowledged", "repeated": "raised"} {
		ev := sampleEvent()
		ev.Kind = kind
		if s := string(FormatSyslog(ev, "h")); !strings.Contains(s, `state="`+state+`"`) {
			t.Errorf("%s: %q", kind, s)
		}
	}
	// a cleared alarm is not urgent any more
	ev := sampleEvent()
	ev.Kind = "cleared"
	if s := string(FormatSyslog(ev, "h")); !strings.HasPrefix(s, "<134>1 ") {
		t.Errorf("cleared priority: %q", s)
	}
}

func selfSigned(t *testing.T, dir string) (certPath string, pool *x509.CertPool, cert tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "collector.test"}, DNSNames: []string{"collector.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(c)
	return certPath, pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// collector is a TLS syslog server that keeps what it is sent (octet counting, RFC 5425).
func collector(t *testing.T, cert tls.Certificate) (addr string, msgs func() []string) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for {
					var n int
					var sp byte
					lenStr := ""
					for {
						b, err := r.ReadByte()
						if err != nil {
							return
						}
						if b == ' ' {
							sp = b
							break
						}
						lenStr += string(b)
					}
					_ = sp
					n, err := strconv.Atoi(lenStr)
					if err != nil {
						return
					}
					buf := make([]byte, n)
					if _, err := ioReadFull(r, buf); err != nil {
						return
					}
					mu.Lock()
					got = append(got, string(buf))
					mu.Unlock()
				}
			}()
		}
	}()
	return ln.Addr().String(), func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }
}

func ioReadFull(r *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func TestTheSyslogChannelDeliversOverTLSWithTheCollectorsNameChecked(t *testing.T) {
	dir := t.TempDir()
	caPath, _, cert := selfSigned(t, dir)
	addr, msgs := collector(t, cert)
	s, err := NewSyslog(SyslogConfig{Addr: addr, ServerName: "collector.test", CAFile: caPath, Hostname: "sbc1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.Send(ctx, sampleEvent()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(msgs()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := msgs()
	if len(got) != 1 || !strings.Contains(got[0], "osbc-alarm") || !strings.Contains(got[0], `id="license.grace"`) {
		t.Fatalf("collector got %q", got)
	}

	// a collector whose certificate names another host is not talked to
	bad, err := NewSyslog(SyslogConfig{Addr: addr, ServerName: "other.test", CAFile: caPath, Hostname: "sbc1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Send(ctx, sampleEvent()); err == nil {
		t.Error("an event was sent to a collector whose certificate does not name it")
	}
	if len(msgs()) != 1 {
		t.Error("the collector got the event anyway")
	}
}

func TestTheSyslogChannelRefusesWhatCouldWeakenIt(t *testing.T) {
	dir := t.TempDir()
	caPath, _, _ := selfSigned(t, dir)
	for name, cfg := range map[string]SyslogConfig{
		"no address":           {CAFile: caPath},
		"no port":              {Addr: "collector.test", CAFile: caPath},
		"a client cert alone":  {Addr: "collector.test:6514", CertFile: caPath},
		"a missing CA file":    {Addr: "collector.test:6514", CAFile: filepath.Join(dir, "none.pem")},
		"a CA file of no cert": {Addr: "collector.test:6514", CAFile: writeFile(t, dir, "junk.pem", "junk")},
	} {
		if _, err := NewSyslog(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type recSink struct {
	mu   sync.Mutex
	got  []Event
	fail bool
}

func (r *recSink) Send(_ context.Context, ev Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return fmt.Errorf("down")
	}
	r.got = append(r.got, ev)
	return nil
}

func TestTheRunnerDeliversInOrderKeepsWhatItCouldNotSendAndSaysSo(t *testing.T) {
	e, clk, _ := newEngine(t)
	e.Register("syslog")
	s := &recSink{fail: true}
	_ = e.Raise("license.grace", "", "")
	_ = e.Raise("audit.forward.failing", "", "")
	if n := Deliver(context.Background(), e, s, "syslog"); n != 0 {
		t.Fatalf("delivered %d to a sink that is down", n)
	}
	if len(e.Pending()) < 2 {
		t.Fatalf("events were dropped: %+v", e.Pending())
	}
	found := false
	for _, a := range e.Active() {
		found = found || (a.ID == "alarm.delivery.failing" && a.Key == "syslog")
	}
	if !found {
		t.Error("a failing channel raised no alarm")
	}
	s.mu.Lock()
	s.fail = false
	s.mu.Unlock()
	clk.t = clk.t.Add(time.Second)
	n := Deliver(context.Background(), e, s, "syslog")
	if n < 2 || s.got[0].Alarm.ID != "license.grace" || s.got[1].Alarm.ID != "audit.forward.failing" {
		t.Fatalf("delivered %d in the order %+v", n, s.got)
	}
	// the failure alarm is cleared; its own raise and clear events follow
	for _, a := range e.Active() {
		if a.ID == "alarm.delivery.failing" {
			t.Error("the delivery alarm was not cleared when the channel came back")
		}
	}
	Deliver(context.Background(), e, s, "syslog")
	if len(e.Pending()) != 0 {
		t.Errorf("left %+v", e.Pending())
	}
}
