// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The helper that watches the certificates reads the tls.cfg this renderer writes: the lines it looks for are the ones written, for the listener's certificate and
// its CA file, and the paths of the certificate directory are the only ones it opens.
func TestTheCertificateWatcherFindsTheFilesTheRenderedTLSConfigurationNames(t *testing.T) {
	dir := t.TempDir()
	cfg := strings.ReplaceAll(mustRender(t, withTLS())["tls.cfg"], "/etc/osbc/tls/", dir+"/")
	end := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, name := range []string{"server.crt", "clients-ca.pem", "carrier-ca.pem", "client.crt"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: end.Add(-time.Hour), NotAfter: end}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if base, ok := strings.CutSuffix(name, ".crt"); ok {
			kd, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, base+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	p := filepath.Join(dir, "tls.cfg")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _ := sigstatus.ReadCerts(p, dir+"/")
	seen := map[string]bool{}
	for _, c := range got {
		if c.Error != "" || !c.NotAfter.Equal(end) {
			t.Errorf("%+v", c)
		}
		seen[filepath.Base(c.File)] = true
	}
	for _, f := range []string{"server.crt", "clients-ca.pem", "carrier-ca.pem", "client.crt"} {
		if !seen[f] {
			t.Errorf("the watcher does not find %s in the rendered configuration:\n%s", f, cfg)
		}
	}
}
