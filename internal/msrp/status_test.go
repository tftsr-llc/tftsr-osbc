// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestTheStatusIsWrittenForOthersToReadAndIsBelievedOnlyWhileCurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	in := Status{Updated: now, MaxSessions: 10, Stats: Stats{Sessions: 3, RefusedFull: 2}, Lists: []ListState{{Context: "psap", Loaded: true, NextUpdate: now.Add(time.Hour)}}}
	if err := WriteStatus(path, in); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("%v %v", fi, err)
	}
	out, err := ReadStatus(path, now.Add(10*time.Second))
	if err != nil || out.Stats.Sessions != 3 || out.Stats.RefusedFull != 2 || len(out.Lists) != 1 || out.Lists[0].Context != "psap" {
		t.Fatalf("%+v %v", out, err)
	}
	for _, at := range []time.Time{now.Add(time.Minute), now.Add(-time.Minute)} {
		if _, err := ReadStatus(path, at); err == nil {
			t.Errorf("a status of another time was believed at %v", at)
		}
	}
	if _, err := ReadStatus(filepath.Join(t.TempDir(), "none"), now); err == nil {
		t.Error("no file")
	}
}

func TestARelayThatIsFullCountsWhatItRefuses(t *testing.T) {
	cfg := testConfig()
	cfg.MaxSessions = 1
	g := newRig(t, cfg)
	leg := func() LegSpec { return LegSpec{Local: g.local(), Accept: true, Allow: lo()} }
	if _, err := g.relay.Open(leg(), leg()); err != nil {
		t.Fatal(err)
	}
	if _, err := g.relay.Open(leg(), leg()); err == nil {
		t.Fatal("no limit")
	}
	if st := g.relay.Stats(); st.RefusedFull != 1 {
		t.Errorf("%+v", st)
	}
}

func TestTheStateOfEachRevocationListIsTold(t *testing.T) {
	in, _, psap := secureService(t)
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, psap.cert, psap.key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in.TLS.Trunks[0].CRL = filepath.Join(dir, "psap.pem")
	in.TLS.Callers.CRL = filepath.Join(dir, "relay.pem")
	if err := os.WriteFile(in.TLS.Trunks[0].CRL, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.TLS.Callers.CRL, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := in.TLS.Revocations(t.Logf).Lists(now)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if got[0].Context != "psap" || !got[0].Loaded || got[0].Error != "" || got[0].NextUpdate.IsZero() {
		t.Errorf("%+v", got[0])
	}
	if got[1].Context != "relay" || got[1].Loaded || got[1].Error == "" {
		t.Errorf("%+v", got[1])
	}
}

// The status is another service's, in a directory it owns: nothing it puts there may hold up or mislead the reader.
func TestAStatusThatIsNotAPlainFileOfItsWriterIsNotRead(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	good := filepath.Join(dir, "good.json")
	if err := WriteStatus(good, Status{Updated: now}); err != nil {
		t.Fatal(err)
	}
	fifo, link, loose := filepath.Join(dir, "fifo"), filepath.Join(dir, "link"), filepath.Join(dir, "loose")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteStatus(loose, Status{Updated: now}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o666); err != nil { //nolint:gosec // the case under test
		t.Fatal(err)
	}
	for _, p := range []string{fifo, link, loose, dir} {
		done := make(chan error, 1)
		go func() { _, err := ReadStatus(p, now); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s was read", filepath.Base(p))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("reading %s hangs", filepath.Base(p))
		}
	}
}
