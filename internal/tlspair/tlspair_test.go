// SPDX-License-Identifier: AGPL-3.0-only

package tlspair

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func pairOf(t *testing.T, k crypto.Signer) (cert, key []byte) {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sbc"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestTheKeyOfEveryKindIsComparedWithTheFirstCertificate(t *testing.T) {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ec := ecKey(t)
	other, otherKey := pairOf(t, ecKey(t))
	for name, k := range map[string]crypto.Signer{"rsa": r, "ed25519": ed, "ec": ec} {
		cert, key := pairOf(t, k)
		if err := Check(cert, key); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := Check(cert, otherKey); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s with another key: %v", name, err)
		}
		if err := Check(append(slices.Clone(cert), other...), key); err != nil {
			t.Errorf("%s with a chain: %v", name, err)
		}
		if err := Check(append(slices.Clone(other), cert...), key); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: only the first certificate is the SBC's own: %v", name, err)
		}
	}
	ecd, _ := x509.MarshalECPrivateKey(ec)
	cert, _ := pairOf(t, ec)
	old := append([]byte("-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecd})...)
	if err := Check(cert, old); err != nil {
		t.Errorf("the older form of a key: %v", err)
	}
	if err := Check(cert, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(r)})); !errors.Is(err, ErrMismatch) {
		t.Errorf("a key of another kind: %v", err)
	}
}

// The library of the signalling service reads forms that this one does not: what cannot be judged is not refused, or a pair that works would be.
func TestWhatCannotBeJudgedIsNotRefusedAndAFileWithoutItsBlockIs(t *testing.T) {
	cert, key := pairOf(t, ecKey(t))
	odd := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("odd")})
	if err := Check(cert, odd); err != nil {
		t.Errorf("%v", err)
	}
	if err := Check(nil, key); err == nil {
		t.Error("no certificate")
	}
	if err := Check(cert, cert); err == nil {
		t.Error("no key")
	}
}

const profile = `
[server:192.0.2.10:5061]
certificate = /etc/osbc/tls/a.crt
private_key = /etc/osbc/tls/a.key
[server:default]
certificate = /etc/osbc/tls/a.crt
private_key = /etc/osbc/tls/a.key
[client:default]
ca_list = /etc/osbc/tls/ca.pem
# certificate = /etc/osbc/tls/no.crt
[client:any]
private_key = /etc/osbc/tls/b.key
certificate = /etc/osbc/tls/b.crt
`

func TestThePairsOfAProfile(t *testing.T) {
	want := []Pair{{"/etc/osbc/tls/a.crt", "/etc/osbc/tls/a.key"}, {"/etc/osbc/tls/b.crt", "/etc/osbc/tls/b.key"}}
	if got := InUse(profile); !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

func TestTheFilesOfAProfileAreChecked(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/osbc/tls")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	put := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ac, ak := pairOf(t, ecKey(t))
	bc, bk := pairOf(t, ecKey(t))
	put("a.crt", ac)
	put("a.key", ak)
	put("b.crt", bc)
	if err := CheckProfile(root, profile); err == nil || !strings.Contains(err.Error(), "/etc/osbc/tls/b.key") {
		t.Errorf("a missing key: %v", err)
	}
	put("b.key", ak)
	err := CheckProfile(root, profile)
	if !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "/etc/osbc/tls/b.crt") || !strings.Contains(err.Error(), "/etc/osbc/tls/b.key") {
		t.Errorf("a key of another certificate: %v", err)
	}
	put("b.key", bk)
	if err := CheckProfile(root, profile); err != nil {
		t.Errorf("%v", err)
	}
	if err := CheckProfile(root, ""); err != nil {
		t.Errorf("no TLS: %v", err)
	}
}
