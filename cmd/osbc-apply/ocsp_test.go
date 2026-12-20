// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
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

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
)

func certPEM(t *testing.T, cn string) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func ocspRoot(t *testing.T) (string, config.Config) {
	t.Helper()
	root := t.TempDir()
	tls := filepath.Join(root, "etc/osbc/tls")
	if err := os.MkdirAll(tls, 0o750); err != nil {
		t.Fatal(err)
	}
	chain := append(certPEM(t, "peer"), certPEM(t, "intermediate")...)
	for name, b := range map[string][]byte{"ca.pem": certPEM(t, "ca"), "peer.pem": chain} {
		if err := os.WriteFile(filepath.Join(tls, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root, config.Config{TLSContexts: []config.TLSContext{
		{Name: "carrier", CAFile: "/etc/osbc/tls/ca.pem", OCSPURL: "http://ocsp.example.net/", OCSPCertFiles: []string{"/etc/osbc/tls/peer.pem"}},
		{Name: "plain", CAFile: "/etc/osbc/tls/ca.pem"},
	}}
}

func TestTheOCSPSourcesHoldTheCAsAndTheFirstCertificateOfEachPinnedFile(t *testing.T) {
	root, c := ocspRoot(t)
	var log bytes.Buffer
	srcs := ocspSources(root, c, &log)
	if len(srcs) != 1 || srcs[0].Context != "carrier" || srcs[0].URL != "http://ocsp.example.net/" || len(srcs[0].Certs) != 1 {
		t.Fatalf("%+v %s", srcs, log.String())
	}
	if n := strings.Count(srcs[0].Certs[0].PEM, "BEGIN CERTIFICATE"); n != 1 || srcs[0].Certs[0].Name != "peer.pem" {
		t.Fatalf("the pinned certificate holds %d certificates: %+v", n, srcs[0].Certs[0])
	}
	if strings.Contains(srcs[0].CAs, "PRIVATE") || !strings.Contains(srcs[0].CAs, "BEGIN CERTIFICATE") {
		t.Fatalf("the authorities are %q", srcs[0].CAs)
	}
}

func TestAFileThatIsNotACertificateIsKeptEmptyAndSaid(t *testing.T) {
	root, c := ocspRoot(t)
	_ = os.WriteFile(filepath.Join(root, "etc/osbc/tls/peer.pem"), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600)
	var log bytes.Buffer
	srcs := ocspSources(root, c, &log)
	// the context stays, with the certificate empty: it is then said at once that the peer is not checked, and the entries of the context are not cleared
	if len(srcs) != 1 || len(srcs[0].Certs) != 1 || srcs[0].Certs[0].PEM != "" || srcs[0].Certs[0].Name != "peer.pem" || !strings.Contains(log.String(), "peer.pem") {
		t.Fatalf("%+v %q", srcs, log.String())
	}
}

func TestWriteOCSPSourcesWritesThemWhereTheFetcherReadsAndClearsThemWhenThereAreNone(t *testing.T) {
	root, c := ocspRoot(t)
	var log bytes.Buffer
	writeOCSPSources(root, c, &log)
	got, err := ocsp.ReadSources(filepath.Join(root, ocsp.SourcesDir, ocsp.SourcesFile))
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v %s", got, err, log.String())
	}
	c.TLSContexts[0].OCSPURL, c.TLSContexts[0].OCSPCertFiles = "", nil
	writeOCSPSources(root, c, &log)
	if got, err := ocsp.ReadSources(filepath.Join(root, ocsp.SourcesDir, ocsp.SourcesFile)); err != nil || len(got) != 0 {
		t.Fatalf("the sources were not cleared: %v %v", got, err)
	}
}

func TestAnUnreadableAuthorityFileKeepsTheContextWithNoAuthorities(t *testing.T) {
	root, c := ocspRoot(t)
	_ = os.Remove(filepath.Join(root, "etc/osbc/tls/ca.pem"))
	var log bytes.Buffer
	srcs := ocspSources(root, c, &log)
	if len(srcs) != 1 || srcs[0].CAs != "" || len(srcs[0].Certs) != 1 || !strings.Contains(log.String(), "carrier") {
		t.Fatalf("%+v %q", srcs, log.String())
	}
}
