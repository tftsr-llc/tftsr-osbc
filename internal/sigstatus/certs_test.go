// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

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
	"syscall"
	"testing"
	"time"
)

// pemCert makes a self-signed certificate that ends at notAfter.
func pemCert(t *testing.T, cn string, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func tlsCfg(t *testing.T, dir string, files map[string][]byte, cfg string) string {
	t.Helper()
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(dir, "tls.cfg")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTheCertificatesNamedInTheTLSConfigurationAreReadForTheirEndDates(t *testing.T) {
	dir := t.TempDir()
	end := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	chain := append(pemCert(t, "sbc.example.org", end), pemCert(t, "Issuing CA", end.Add(5*365*24*time.Hour))...)
	cfg := tlsCfg(t, dir, map[string][]byte{"sbc.crt": chain, "ca.pem": pemCert(t, "Carrier CA", end.Add(-10*24*time.Hour)), "sbc.key": []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")},
		"[server:192.0.2.10:5061]\nmethod = TLSv1.2+\ncertificate = "+filepath.Join(dir, "sbc.crt")+"\nprivate_key = "+filepath.Join(dir, "sbc.key")+"\nca_list = "+filepath.Join(dir, "ca.pem")+
			"\n[server:default]\ncertificate = "+filepath.Join(dir, "sbc.crt")+"\n")
	got, _ := ReadCerts(cfg, dir+"/")
	if len(got) != 3 {
		t.Fatalf("one entry for each certificate of each file, a file once: %+v", got)
	}
	byFile := map[string][]CertInfo{}
	for _, c := range got {
		byFile[filepath.Base(c.File)] = append(byFile[filepath.Base(c.File)], c)
	}
	if len(byFile["sbc.crt"]) != 2 || !byFile["sbc.crt"][0].NotAfter.Equal(end) || byFile["sbc.crt"][0].Subject != "sbc.example.org" {
		t.Errorf("the chain: %+v", byFile["sbc.crt"])
	}
	if len(byFile["ca.pem"]) != 1 || byFile["ca.pem"][0].Role != "ca" || byFile["sbc.crt"][0].Role != "certificate" {
		t.Errorf("roles: %+v", got)
	}
	if len(byFile["sbc.key"]) != 0 {
		t.Error("a private key file is among the certificates")
	}
}

func TestAFileThatCannotBeReadOrHoldsNoCertificateIsSaidSoAndOneOutsideTheDirectoryIsNotOpened(t *testing.T) {
	dir := t.TempDir()
	cfg := tlsCfg(t, dir, map[string][]byte{"empty.crt": []byte("garbage")},
		"certificate = "+filepath.Join(dir, "missing.crt")+"\ncertificate = "+filepath.Join(dir, "empty.crt")+"\nca_list = /etc/shadow\ncertificate = "+dir+"/../x.crt\n")
	got, _ := ReadCerts(cfg, dir+"/")
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	for _, c := range got {
		if (c.Error != "missing" && c.Error != "no certificate") || !strings.HasPrefix(c.File, dir) {
			t.Errorf("%+v", c)
		}
	}
}

func TestWithNoTLSConfigurationThereAreNoCertificatesToWatch(t *testing.T) {
	if got, err := ReadCerts(filepath.Join(t.TempDir(), "absent.cfg"), "/etc/osbc/tls/"); got != nil || err != nil {
		t.Errorf("%+v %v", got, err)
	}
}

func TestTheCertificatesArePublishedWithTheStatusAndBounded(t *testing.T) {
	dir := t.TempDir()
	end := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	cfg := tlsCfg(t, dir, map[string][]byte{"a.crt": pemCert(t, "a", end)}, "certificate = "+filepath.Join(dir, "a.crt")+"\n")
	oldCfg, oldDir := TLSConfig, CertDir
	TLSConfig, CertDir = cfg, dir+"/"
	defer func() { TLSConfig, CertDir = oldCfg, oldDir }()
	st := Collect(fakeRun(collectCmds(), nil), time.Now())
	if len(st.Certs) != 1 || !st.CertsKnown || !st.Certs[0].NotAfter.Equal(end) {
		t.Fatalf("%+v", st.Certs)
	}
}

func TestAFifoALinkAndAHugeFileAreNotReadAndTheErrorsAreFixedWords(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.crt"), 0o600); err != nil {
		t.Skip(err)
	}
	end := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	real := pemCert(t, "real", end)
	if err := os.WriteFile(filepath.Join(dir, "real.crt"), real, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real.crt"), filepath.Join(dir, "link.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "huge.pem"), append(real, make([]byte, 2<<20)...), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := tlsCfg(t, dir, nil, "certificate = "+dir+"/pipe.crt\ncertificate = "+dir+"/link.crt\nca_list = "+dir+"/huge.pem\n")
	done := make(chan []CertInfo, 1)
	go func() { got, _ := ReadCerts(cfg, dir+"/"); done <- got }()
	select {
	case got := <-done:
		want := map[string]string{"pipe.crt": "not a regular file", "link.crt": "not a regular file", "huge.pem": "too large"}
		if len(got) != 3 {
			t.Fatalf("%+v", got)
		}
		for _, c := range got {
			if want[filepath.Base(c.File)] != c.Error {
				t.Errorf("%+v", c)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO named in the configuration blocks the reader")
	}
}

func TestANameIsClippedAndDuplicatesAndUnreadableBlocksDoNotHideTheRest(t *testing.T) {
	dir := t.TempDir()
	end := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	one := pemCert(t, strings.Repeat("n", 5000)+"\x01", end)
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not asn1")})
	cfg := tlsCfg(t, dir, map[string][]byte{"b.pem": append(append(bad, one...), one...)}, "ca_list = "+dir+"/b.pem\n")
	got, _ := ReadCerts(cfg, dir+"/")
	if len(got) != 1 || len(got[0].Subject) > 64 || len(got[0].Fingerprint) != 16 {
		t.Fatalf("%+v", got)
	}
}

func TestMoreThanTheLimitOfCertificatesIsSaidSoAndTheSBCsOwnFilesComeFirst(t *testing.T) {
	dir := t.TempDir()
	end := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	var bundle []byte
	for i := 0; i < 100; i++ {
		bundle = append(bundle, pemCert(t, "ca", end)...)
	}
	cfg := tlsCfg(t, dir, map[string][]byte{"bundle.pem": bundle, "own.crt": pemCert(t, "own", end)}, "ca_list = "+dir+"/bundle.pem\ncertificate = "+dir+"/own.crt\n")
	got, _ := ReadCerts(cfg, dir+"/")
	if len(got) != 65 || got[0].Subject != "own" || got[64].Error != "too many certificates" {
		t.Fatalf("%d %+v %+v", len(got), got[0], got[len(got)-1])
	}
}

func TestATLSConfigurationThatCannotBeReadIsNotTakenForAbsent(t *testing.T) {
	dir := t.TempDir()
	cfg := tlsCfg(t, dir, nil, "certificate = "+dir+"/a.crt\n")
	if err := os.Chmod(cfg, 0); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads it")
	}
	if got, err := ReadCerts(cfg, dir+"/"); err == nil {
		t.Errorf("%+v", got)
	}
}

func TestTheStartDateOfACertificateIsPublishedToo(t *testing.T) {
	dir := t.TempDir()
	end := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	cfg := tlsCfg(t, dir, map[string][]byte{"a.crt": pemCert(t, "a", end)}, "certificate = "+dir+"/a.crt\n")
	got, _ := ReadCerts(cfg, dir+"/")
	if len(got) != 1 || !got[0].NotBefore.Equal(end.Add(-365*24*time.Hour)) {
		t.Fatalf("%+v", got)
	}
}

func TestAPairThatDoesNotMatchIsSaidSoBesideTheEndDate(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	cd, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cd})
	for name, c := range map[string]struct {
		files map[string][]byte
		want  string
	}{
		"a pair":      {map[string][]byte{"s.crt": cert, "s.key": key}, ""},
		"another key": {map[string][]byte{"s.crt": pemCert(t, "x", time.Now().Add(time.Hour)), "s.key": key}, PairMismatch},
		"not judged":  {map[string][]byte{"s.crt": cert, "s.key": []byte("-----BEGIN A FORM OF ITS OWN-----\n")}, ""},
		"empty key":   {map[string][]byte{"s.crt": cert, "s.key": {}}, PairNoBlock},
		"no key":      {map[string][]byte{"s.crt": cert}, PairNoKey},
	} {
		dir := t.TempDir()
		cfg := tlsCfg(t, dir, c.files, "[server:any]\ncertificate = "+filepath.Join(dir, "s.crt")+"\nprivate_key = "+filepath.Join(dir, "s.key")+"\n")
		got, err := ReadCerts(cfg, dir)
		if err != nil {
			t.Fatal(err)
		}
		var words []string
		dates := 0
		for _, g := range got {
			if g.Error != "" {
				words = append(words, g.Error)
			} else {
				dates++
			}
		}
		if strings.Join(words, ",") != c.want || dates != 1 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
