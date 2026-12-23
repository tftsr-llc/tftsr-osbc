// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// The whole way of an installed SBC: the store asks through the spool, the helper has the real applier. A revocation list that arrives must reach the signalling
// service as a load of its profile. A restart ends every call, and nobody has asked for it.
func TestARevocationListThatArrivesNeverRestartsTheSignallingService(t *testing.T) {
	root, spool := t.TempDir(), t.TempDir()
	if err := os.Chmod(spool, 0o750); err != nil { //nolint:gosec // the mode of the real spool
		t.Fatal(err)
	}
	var restarts, reloads atomic.Int32 // the helper works only while the client waits, but in its own goroutine
	var later atomic.Bool
	ap := &cfgstore.SystemApplier{
		Root:         root,
		Check:        func(context.Context) error { return nil },
		Restart:      func(context.Context) error { restarts.Add(1); return nil },
		Reload:       func(context.Context) error { reloads.Add(1); return nil },
		RestartMedia: func(context.Context) error { restarts.Add(1); return nil },
		Entitlements: func() license.Entitlements {
			ent := license.Free()
			if !later.Load() { // it has lapsed by the time the list arrives
				ent.Features = append(ent.Features, license.FeatureNENA)
			}
			return ent
		},
		Runtime: func(config.Config) render.Runtime {
			capture := "first"
			if later.Load() {
				capture = "second"
			}
			return render.Runtime{CRLKept: map[string]bool{"carrier": later.Load()}, CaptureKeys: map[string]string{"/etc/osbc-capture/hep.secret": capture}}
		},
	}
	helper := &limiter{inner: ap, file: filepath.Join(t.TempDir(), "last"), now: time.Now}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			if _, err := applyspool.Handle(spool, helper, os.Geteuid()); err != nil && !errors.Is(err, applyspool.ErrNoRequest) {
				t.Errorf("the helper: %v", err)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	t.Cleanup(func() { stop(); <-done })

	// the files of the listener have to be there; what is in these cannot be judged, which stops nothing
	tls := filepath.Join(root, "etc/osbc/tls")
	if err := os.MkdirAll(tls, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, kind := range map[string]string{"server.crt": "CERTIFICATE", "server.key": "PRIVATE KEY"} {
		if err := os.WriteFile(filepath.Join(tls, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: []byte("x")}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := cfg()
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
	c.TLSContexts = []config.TLSContext{{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key"},
		{Name: "carrier", CAFile: "/etc/osbc/tls/carrier-ca.pem", CRLURLs: []string{"http://crl.example.net/ca.crl"}}}
	c.Trunks = append(c.Trunks, config.Trunk{Name: "tlspbx", Host: "tls.example.com", Port: 5071, Transport: "tls", TLSContext: "carrier"})
	c.Capture = &config.Capture{Feeds: []config.CaptureFeed{{Name: "hep", Type: "hep", Address: "192.0.2.77:9060", TLSContext: "carrier", SIP: true, AuthKeyFile: "/etc/osbc-capture/hep.secret"}}}
	c.Emergency = &config.Emergency{}
	client := &applyspool.Client{Dir: spool, Timeout: time.Minute, Poll: 2 * time.Millisecond}
	if err := client.Apply(c); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(root, "etc/kamailio", name)) //nolint:gosec // test path
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	main := read("kamailio.cfg")
	before := restarts.Load()

	var store any = client // what cfgstore.Store looks for
	r, ok := store.(interface{ Reapply(config.Config) error })
	if !ok {
		t.Fatal("the client of the helper cannot ask for a load: the store makes an apply of it, which is a restart")
	}
	later.Store(true) // a password was uploaded too: it waits for the commit that takes it
	if err := r.Reapply(c); err != nil {
		t.Fatal(err)
	}
	if restarts.Load() != before || reloads.Load() != 1 {
		t.Errorf("%d restarts, %d loads", restarts.Load()-before, reloads.Load())
	}
	if !strings.Contains(read("tls.cfg"), "crl = /var/lib/osbc-crl/carrier.pem") {
		t.Error("the profile does not name the list")
	}
	if read("kamailio.cfg") != main {
		t.Error("something else of the configuration went live with the list")
	}
}
