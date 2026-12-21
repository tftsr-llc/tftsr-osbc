// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func running(c config.Config, ok bool) func() (config.Config, bool) {
	return func() (config.Config, bool) { return c, ok }
}

func TestTheManagementAddressToServeIsTheRunningConfigurationsAndKeepsThePort(t *testing.T) {
	pair := func(vip string) config.Config { return config.Config{HA: &config.HA{ManagementVIP: vip}} }
	for _, c := range []struct {
		name string
		cfg  config.Config
		ok   bool
		want string
	}{
		{"a pair with the address", pair("10.0.0.20/24"), true, "10.0.0.20:8443"},
		{"an IPv6 address", pair("fd00::20/64"), true, "[fd00::20]:8443"},
		{"a pair without it", pair(""), true, ""},
		{"no pair", config.Config{}, true, ""},
		{"no running configuration", pair("10.0.0.20/24"), false, ""},
		{"an address that is not one", pair("mgmt.example.com"), true, ""},
		{"a wildcard", pair("0.0.0.0/0"), true, ""},
	} {
		if got := managementVIPAddr(running(c.cfg, c.ok), "8443"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// fakeServe records the listeners the watcher opens and lets a test end them.
type fakeVIPServe struct {
	mu       sync.Mutex
	listened []string
	failFor  map[string]bool
	logs     []string
}

func (f *fakeVIPServe) listen(ctx context.Context, addr string) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listened = append(f.listened, addr)
	if f.failFor[addr] {
		return nil, &net.OpError{Op: "listen", Err: net.ErrClosed}
	}
	return (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
}

func (f *fakeVIPServe) serve(ctx context.Context, ln net.Listener) error {
	<-ctx.Done()
	_ = ln.Close()
	return nil
}

func (f *fakeVIPServe) logf(format string, a ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, strings.TrimSpace(format))
}

func (f *fakeVIPServe) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.listened)
}

func TestTheWatcherListensOnTheManagementAddressWhenTheConfigurationHasOneAndOnlyThen(t *testing.T) {
	var mu sync.Mutex
	cfg := config.Config{}
	get := func() (config.Config, bool) { mu.Lock(); defer mu.Unlock(); return cfg, true }
	set := func(c config.Config) { mu.Lock(); cfg = c; mu.Unlock() }
	f := &fakeVIPServe{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchManagementVIP(ctx, vipWatch{Running: get, Port: "8443", Every: 5 * time.Millisecond, Listen: f.listen, Serve: f.serve, Logf: f.logf})
	}()
	time.Sleep(60 * time.Millisecond)
	if n := f.count(); n != 0 {
		t.Fatalf("no address in the configuration, but %d listeners were opened", n)
	}
	set(config.Config{HA: &config.HA{ManagementVIP: "10.0.0.20/24"}})
	waitFor(t, func() bool { return f.count() == 1 })
	f.mu.Lock()
	first := f.listened[0]
	f.mu.Unlock()
	if first != "10.0.0.20:8443" {
		t.Errorf("listened on %q", first)
	}
	time.Sleep(60 * time.Millisecond)
	if n := f.count(); n != 1 {
		t.Errorf("the same address is listened on again: %d", n)
	}
	// a change of the address moves the listener
	set(config.Config{HA: &config.HA{ManagementVIP: "10.0.0.21/24"}})
	waitFor(t, func() bool { return f.count() == 2 })
	// the address taken out of the configuration: the listener ends and none is opened
	set(config.Config{})
	time.Sleep(60 * time.Millisecond)
	if n := f.count(); n != 2 {
		t.Errorf("a listener was opened for no address: %d", n)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the watcher did not stop")
	}
}

func TestAListenFailureIsTriedAgainAndLoggedOnce(t *testing.T) {
	f := &fakeVIPServe{failFor: map[string]bool{"10.0.0.20:8443": true}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchManagementVIP(ctx, vipWatch{Running: running(config.Config{HA: &config.HA{ManagementVIP: "10.0.0.20/24"}}, true), Port: "8443",
		Every: 5 * time.Millisecond, Listen: f.listen, Serve: f.serve, Logf: f.logf})
	waitFor(t, func() bool { return f.count() >= 3 })
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.logs) != 1 {
		t.Errorf("a failure that lasts is logged %d times", len(f.logs))
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the condition was not met in time")
}

func certFor(t *testing.T, ips []net.IP, dns []string) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: ips, DNSNames: dns}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestTheCertificateNamesTheManagementAddressOrItIsWarnedOf(t *testing.T) {
	named := certFor(t, []net.IP{net.ParseIP("10.0.0.20")}, nil)
	other := certFor(t, []net.IP{net.ParseIP("10.0.0.5")}, []string{"sbc.example.com"})
	if !certNamesAddress(named, "10.0.0.20") {
		t.Error("the certificate that names the address was not accepted")
	}
	if certNamesAddress(other, "10.0.0.20") {
		t.Error("a certificate for another address was accepted")
	}
	if certNamesAddress(tls.Certificate{}, "10.0.0.20") {
		t.Error("no certificate names it")
	}
}
