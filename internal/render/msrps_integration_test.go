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
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

// MSRPS calls through the real script and the real relay: the certificates of the two sides have authorities of their own, the relay has its own.

// testIdentity is an authority and a certificate of it for ip.
func testIdentity(t *testing.T, ip string) (ca, cert, key string) {
	ca, cert, key, _ = testIdentityAndLists(t, ip)
	return
}

// testIdentityAndLists also makes revocation lists of the authority: list(n) revokes serial n (the certificate's is 2).
func testIdentityAndLists(t *testing.T, ip string) (ca, cert, key string, list func(serial int64) string) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	make := func(tpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	ck, lk := newKey(), newKey()
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caCert, caPEM := make(caTpl, caTpl, &ck.PublicKey, ck)
	_, leafPEM := make(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "peer"}, NotBefore: caTpl.NotBefore, NotAfter: caTpl.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IPAddresses: []net.IP{net.ParseIP(ip)}},
		caCert, &lk.PublicKey, ck)
	der, err := x509.MarshalECPrivateKey(lk)
	if err != nil {
		t.Fatal(err)
	}
	list = func(serial int64) string {
		l, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(serial), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour),
			RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(serial), RevocationTime: time.Now().Add(-time.Minute)}}}, caCert, ck)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: l}))
	}
	return string(caPEM), string(leafPEM), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), list
}

// msrpsSBC is msrpSBC with MSRPS: the relay has a certificate and the callers' authority, the trunk its own.
func msrpsSBC(t *testing.T) *sbc {
	t.Helper()
	s, _ := msrpsSBCWithList(t)
	return s
}

// msrpsSBCWithList also has addresses for the trunk's revocation list: keepList(n) puts a list that revokes serial n where the relay reads it.
func msrpsSBCWithList(t *testing.T) (*sbc, func(serial int64)) {
	t.Helper()
	var trunkList func(int64) string
	var authorities map[string]string
	var relayCert, relayKey string
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	s := startSBCPrepared(t, func(c *config.Config) {
		c.Emergency = &config.Emergency{Numbers: []string{"911", "933"}}
		c.TLSContexts = append(c.TLSContexts,
			config.TLSContext{Name: "msrp-relay", CertificateFile: "/etc/osbc/tls/msrp.crt", PrivateKeyFile: "/etc/osbc/tls/msrp.key", CAFile: "/etc/osbc/tls/callers.pem"},
			config.TLSContext{Name: "carrier-msrp", CAFile: "/etc/osbc/tls/carrier.pem", CRLURLs: []string{"http://crl.example.com/carrier.crl"}})
		c.MSRP = &config.MSRP{TLSContext: "msrp-relay"}
		c.Trunks[0].MSRP, c.Trunks[0].MSRPTLSContext = true, "carrier-msrp"
	}, func(f Files) {
		doc, err := msrp.Install(f[MSRPConfigFile], func(p string) ([]byte, error) { return []byte(authorities[p]), nil })
		if err != nil {
			t.Fatal(err)
		}
		f[MSRPConfigFile], f[MSRPCertFile], f[MSRPKeyFile] = doc, relayCert, relayKey
	}, func(dir, ip string) {
		callersCA, callerCert, callerKey := testIdentity(t, ip)
		carrierCA, trunkCert, trunkKey, lists := testIdentityAndLists(t, ip)
		trunkList = lists
		relayCA, c, k := testIdentity(t, ip)
		relayCert, relayKey = c, k
		authorities = map[string]string{"/etc/osbc/tls/callers.pem": callersCA, "/etc/osbc/tls/carrier.pem": carrierCA}
		for name, b := range map[string]string{"caller.crt": callerCert, "caller.key": callerKey, "trunk.crt": trunkCert, "trunk.key": trunkKey, "relay-ca.pem": relayCA} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(b), 0o644); err != nil { //nolint:gosec // test keys, read in the container
				t.Fatal(err)
			}
		}
	})
	if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(s.dir, "osbc-msrp"), "./cmd/osbc-msrp"); err != nil {
		t.Fatalf("building the relay: %v\n%s", err, out)
	}
	s.detach("", "/work/osbc-msrp run -config /work/"+MSRPConfigFile)
	s.waitPort("127.0.0.1", 8097)
	return s, func(serial int64) {
		if err := os.WriteFile(filepath.Join(s.dir, "carrier-msrp.pem"), []byte(trunkList(serial)), 0o644); err != nil { //nolint:gosec // a public list
			t.Fatal(err)
		}
		if out, err := s.exec("sh", "-c", "mkdir -p "+CRLDir+" && cp /work/carrier-msrp.pem "+CRLDir+"/carrier-msrp.new && mv "+CRLDir+"/carrier-msrp.new "+CRLDir+"/carrier-msrp.pem"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
}

func TestAnMSRPSCallCrossesTheSBCAndEndsWithTheCall(t *testing.T) {
	s := msrpsSBC(t)
	if got := s.probe("msrps-call"); got != "OK" {
		t.Fatal(got)
	}
	s.settles(0)
}

func TestAnMSRPSTrunkLegIsNotTakenByACertificateOfTheCallersAuthority(t *testing.T) {
	s := msrpsSBC(t)
	if got := s.probe("msrps-wrong-cert"); got != "REFUSED" {
		t.Fatal(got)
	}
}

func TestAPlainMSRPOfferToAnMSRPSTrunkIsRefusedBeforeTheTrunkSeesIt(t *testing.T) {
	s := msrpsSBC(t)
	got := s.probe("msrp-status")
	if !strings.Contains(got, `status="SIP/2.0 488`) || !strings.Contains(got, "trunk=none") {
		t.Fatal(got)
	}
	s.settles(0)
}

// A kept list refuses the certificates on it and no others.
func TestAnMSRPSTrunkWithARevokedCertificateIsRefused(t *testing.T) {
	for _, tc := range []struct {
		revoked int64
		want    string
	}{{9, "OK"}, {2, "FAIL trunk bind"}} {
		s, keepList := msrpsSBCWithList(t)
		keepList(tc.revoked)
		if got := s.probe("msrps-call"); !strings.HasPrefix(got, tc.want) {
			t.Fatalf("serial %d revoked: %s", tc.revoked, got)
		}
	}
}
