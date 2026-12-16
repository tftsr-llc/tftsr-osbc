// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func testAuthority(t *testing.T, serial int64) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "a"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func msrpsCfg() config.Config {
	c := msrpCfg()
	c.TLSContexts = []config.TLSContext{
		{Name: "msrp-relay", CertificateFile: "/etc/osbc/tls/msrp.crt", PrivateKeyFile: "/etc/osbc/tls/msrp.key", CAFile: "/etc/osbc/tls/callers.pem"},
		{Name: "carrier-msrp", CAFile: "/etc/osbc/tls/carrier.pem"}}
	c.MSRP.TLSContext = "msrp-relay"
	c.Trunks[0].MSRPTLSContext = "carrier-msrp"
	return c
}

// The sidecar gets copies of its certificate and key, and the authorities inside its configuration: it has no right to /etc/osbc/tls.
func TestTheMSRPSidecarGetsItsCertificateAndTheAuthorities(t *testing.T) {
	a, ran, root := msrpApplier(t)
	if err := a.Apply(msrpsCfg()); err == nil {
		t.Fatal("applied without the files of the TLS contexts")
	}
	dir := filepath.Join(root, "etc/osbc/tls")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	callers, carrier := testAuthority(t, 1), testAuthority(t, 2)
	put := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("msrp.crt", []byte("the certificate"))
	put("msrp.key", []byte("the key"))
	put("callers.pem", callers)
	put("carrier.pem", carrier)
	*ran = nil
	if err := a.Apply(msrpsCfg()); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "msrp:true", "kamailio")
	out := filepath.Join(root, "etc/osbc-msrp")
	doc, err := os.ReadFile(filepath.Join(out, "osbc.json")) //nolint:gosec // a test
	if err != nil {
		t.Fatal(err)
	}
	sc, err := msrp.ParseServiceConfig(strings.NewReader(string(doc)))
	if err != nil || sc.TLS == nil || sc.TLS.Callers.PEM != string(callers) || sc.TLS.Trunks[0].PEM != string(carrier) {
		t.Fatalf("%v in %s", err, doc)
	}
	for name, want := range map[string]string{render.MSRPCertFile: "the certificate", render.MSRPKeyFile: "the key"} {
		p := filepath.Join(out, name)
		b, err := os.ReadFile(p) //nolint:gosec // a test
		if err != nil || string(b) != want {
			t.Errorf("%s: %q %v", name, b, err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
	// a renewed authority or key is taken up by the relay alone
	for name, b := range map[string][]byte{"carrier.pem": testAuthority(t, 3), "msrp.key": []byte("a new key")} {
		put(name, b)
		if err := a.Apply(msrpsCfg()); err != nil {
			t.Fatal(err)
		}
		wantRan(t, ran, "msrp:true")
	}
	// without the secure side the copies go
	if err := a.Apply(msrpCfg()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{render.MSRPCertFile, render.MSRPKeyFile} {
		if _, err := os.Stat(filepath.Join(out, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is left: %v", name, err)
		}
	}
}
