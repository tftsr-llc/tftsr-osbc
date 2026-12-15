// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testCA is a throw-away certificate authority for one test.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue writes name.crt and name.key under dir. The files are fixtures read by a container with no capabilities, so
// they are world readable; the keys are generated for the test and never leave it.
func (ca *testCA) issue(t *testing.T, dir, name, cn string, usage x509.ExtKeyUsage, dns []string, ips ...string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: dns,
	}
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(dir, name+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeFixture(t, filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func writeFixture(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o644); err != nil { //nolint:gosec // fixture read by a container
		t.Fatal(err)
	}
}

// writeTestPKI creates, under dir/tls, the certificates the TLS tests use:
//
//	ca.pem                  the authority that signs everything the SBC should trust
//	server, client, trunk   signed by it (the SBC's listener, a client of the listener, the TLS trunk)
//	sbc-client              the certificate the SBC presents to the trunk
//	rogue-client, untrusted-trunk   signed by another authority the SBC does not trust
func writeTestPKI(t *testing.T, dir, ip string) *testCA {
	t.Helper()
	tdir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(tdir, 0o755); err != nil { //nolint:gosec // fixture directory read by a container
		t.Fatal(err)
	}
	// the keys are fixtures, but they are real keys in a working tree: remove them as soon as the test ends
	t.Cleanup(func() { _ = os.RemoveAll(tdir) })
	root, rogue := newTestCA(t, "osbc test root"), newTestCA(t, "osbc rogue root")
	writeFixture(t, filepath.Join(tdir, "ca.pem"), root.pem)
	root.issue(t, tdir, "server", "sbc.test", x509.ExtKeyUsageServerAuth, []string{"sbc.test"}, ip)
	root.issue(t, tdir, "client", "a client", x509.ExtKeyUsageClientAuth, nil)
	root.issue(t, tdir, "trunk", "pbx.test", x509.ExtKeyUsageServerAuth, []string{"pbx.test"}, ip)
	root.issue(t, tdir, "other-trunk", "other.test", x509.ExtKeyUsageServerAuth, []string{"other.test"}, ip)
	// a wildcard certificate, as a carrier may hold, and a certificate that has no DNS name (only a common name)
	root.issue(t, tdir, "wild-trunk", "wild", x509.ExtKeyUsageServerAuth, []string{"*.pbx.test"}, ip)
	root.issue(t, tdir, "sbc-client", "osbc-sbc", x509.ExtKeyUsageClientAuth, nil)
	rogue.issue(t, tdir, "rogue-client", "a stranger", x509.ExtKeyUsageClientAuth, nil)
	root.issue(t, tdir, "peer", "an esrp", x509.ExtKeyUsageClientAuth, []string{"ESRP.test"})
	root.issue(t, tdir, "peer-cn", "esrp.test", x509.ExtKeyUsageClientAuth, nil)
	root.issue(t, tdir, "peer-other", "esrp.test", x509.ExtKeyUsageClientAuth, []string{"other.test"})
	rogue.issue(t, tdir, "untrusted-trunk", "pbx.test", x509.ExtKeyUsageServerAuth, []string{"pbx.test"}, ip)
	return root
}
