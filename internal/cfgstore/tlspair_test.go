// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/tlspair"
)

// writeTLSPair makes a certificate and its key, and writes them as the files named in the folder of the TLS files under root (an empty name writes nothing).
func writeTLSPair(t *testing.T, root, cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "etc/osbc/tls")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*pem.Block{cert: {Type: "CERTIFICATE", Bytes: der}, key: {Type: "PRIVATE KEY", Bytes: kd}} {
		if name == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Kamailio's own check accepts a key of another certificate, a reload refuses it, and a start ends on it. An apply restarts, and its way back after a failed reload or
// restart is a restart too: with such a pair on the disk nothing may be restarted or reloaded.
func TestWithAPairThatDoesNotMatchNothingIsRestartedOrReloaded(t *testing.T) {
	a, st, root := newApplier(t)
	reloads := 0
	a.Reload = func(context.Context) error { reloads++; return errors.New("the service refused the profile") }
	kept := false
	a.Runtime = func(config.Config) render.Runtime { return render.Runtime{CRLKept: map[string]bool{"carrier": kept}} }
	with := func(port int, cert, key string) config.Config {
		c := cfg(port)
		c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
		c.TLSContexts = []config.TLSContext{
			{Name: "server", CertificateFile: "/etc/osbc/tls/" + cert, PrivateKeyFile: "/etc/osbc/tls/" + key},
			{Name: "carrier", CAFile: "/etc/osbc/tls/carrier-ca.pem", CRLURLs: []string{"http://crl.example.net/ca.crl"}},
		}
		c.Trunks = append(c.Trunks, config.Trunk{Name: "tlspbx", Host: "tls.example.com", Port: 5071, Transport: "tls", TLSContext: "carrier"})
		return c
	}
	writeTLSPair(t, root, "a.crt", "a.key")
	if err := a.Apply(with(5060, "a.crt", "a.key")); err != nil || st.restarts != 1 {
		t.Fatalf("%v, %d restarts", err, st.restarts)
	}
	before := installedRoutes(t, root)

	// a commit that names a new pair, with the certificate of another key
	writeTLSPair(t, root, "b.crt", "")
	writeTLSPair(t, root, "", "b.key")
	err := a.Apply(with(5060, "b.crt", "b.key"))
	if !errors.Is(err, tlspair.ErrMismatch) || !strings.Contains(err.Error(), "/etc/osbc/tls/b.key") {
		t.Errorf("%v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "etc/kamailio/tls.cfg")); !strings.Contains(string(b), "a.crt") || strings.Contains(string(b), "b.crt") { //nolint:gosec // test path
		t.Error("the profile of the pair that works was not put back")
	}

	// the key in use was replaced on the host: a change of something else would restart, and an arriving revocation list would reload
	writeTLSPair(t, root, "", "a.key")
	if err := a.Apply(with(5099, "a.crt", "a.key")); !errors.Is(err, tlspair.ErrMismatch) {
		t.Errorf("%v", err)
	}
	kept = true
	if err := a.Reapply(with(5060, "a.crt", "a.key")); !errors.Is(err, tlspair.ErrMismatch) {
		t.Errorf("%v", err)
	}
	if st.restarts != 1 || reloads != 0 || installedRoutes(t, root) != before {
		t.Errorf("%d restarts, %d reloads", st.restarts, reloads)
	}

	// the renewal under new names, whole
	writeTLSPair(t, root, "b.crt", "b.key")
	if err := a.Apply(with(5060, "b.crt", "b.key")); err != nil || st.restarts != 2 {
		t.Errorf("%v, %d restarts", err, st.restarts)
	}
}

// A file this program cannot read, and Kamailio perhaps can, must not stop every change of the site.
func TestAPairThatCannotBeJudgedDoesNotStopAnApply(t *testing.T) {
	a, st, root := newApplier(t)
	c := cfg(5060)
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
	c.TLSContexts = []config.TLSContext{{Name: "server", CertificateFile: "/etc/osbc/tls/a.crt", PrivateKeyFile: "/etc/osbc/tls/a.key"}}
	writeTLSPair(t, root, "a.crt", "")
	if err := os.WriteFile(filepath.Join(root, "etc/osbc/tls/a.key"), []byte("-----BEGIN A FORM OF ITS OWN-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(c); err != nil || st.restarts != 1 {
		t.Errorf("%v, %d restarts", err, st.restarts)
	}
	// an empty one can be loaded by nothing
	if err := os.WriteFile(filepath.Join(root, "etc/osbc/tls/a.key"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c.Listen.UDPPort = 5099
	if err := a.Apply(c); !errors.Is(err, tlspair.ErrNoBlock) || st.restarts != 1 {
		t.Errorf("an empty key file: %v, %d restarts", err, st.restarts)
	}
}
