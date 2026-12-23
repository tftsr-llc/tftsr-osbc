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

// OpenSSL, which reads the files for the signalling service, takes a file that starts with a UTF-8 byte order mark (some editors write one).
func TestAByteOrderMarkIsNoPartOfTheFile(t *testing.T) {
	const bom = "\ufeff"
	mark := func(b []byte) []byte { return append([]byte(bom), b...) }
	cert, key := pairOf(t, ecKey(t))
	other, otherKey := pairOf(t, ecKey(t))
	for name, c := range map[string]struct {
		cert, key []byte
		want      error
	}{
		"a certificate and its chain":     {mark(append(slices.Clone(cert), other...)), key, nil},
		"a single certificate":            {mark(cert), key, nil},
		"a key":                           {cert, mark(key), nil},
		"another certificate, its chain":  {mark(append(slices.Clone(other), cert...)), key, ErrMismatch},
		"a single certificate, other key": {mark(cert), otherKey, ErrMismatch},
		"the key of another":              {cert, mark(otherKey), ErrMismatch},
	} {
		if err := Check(c.cert, c.key); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// Only a certificate and a key that were both read and differ are a mismatch. The library of the signalling service reads forms that this one does not: a pair that
// works must not be refused because it cannot be judged here.
func TestWhatCannotBeReadIsNotJudged(t *testing.T) {
	cert, _ := pairOf(t, ecKey(t))
	_, otherKey := pairOf(t, ecKey(t))
	odd := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("odd")})
	cut := append(slices.Clone(cert[:len(cert)/2]), '\n') // a block that begins and does not end
	for name, c := range map[string][2][]byte{
		"a key of an unknown form":        {cert, odd},
		"no key":                          {cert, cert},
		"a damaged first certificate":     {append(slices.Clone(cut), cert...), otherKey},
		"a damaged block after the first": {append(slices.Clone(cert), cut...), otherKey},
		"a damaged block beside the key":  {cert, append(slices.Clone(otherKey), cut...)},
		"a mark that is not at the start": {append([]byte("\n\ufeff"), cert...), otherKey},
	} {
		if err := Check(c[0], c[1]); !errors.Is(err, ErrNotJudged) || errors.Is(err, ErrMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A file that was read and in which no block begins cannot be loaded by anything.
func TestAFileInWhichNoBlockBeginsIsRefused(t *testing.T) {
	cert, key := pairOf(t, ecKey(t))
	odd := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("odd")})
	for name, c := range map[string][2][]byte{
		"an empty certificate file":           {{}, key},
		"an empty key file":                   {cert, {}},
		"a mark and nothing else":             {cert, []byte("\ufeff")},
		"a file without its start":            {cert, key[len(key)/2:]},
		"an empty key file, odd certificate":  {odd, {}},
		"an empty certificate file, odd key ": {{}, odd},
	} {
		if err := Check(c[0], c[1]); !errors.Is(err, ErrNoBlock) || errors.Is(err, ErrNotJudged) {
			t.Errorf("%s: %v", name, err)
		}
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
	var notes []string
	note := func(err error) { notes = append(notes, err.Error()) }
	if err := CheckProfile(root, profile, note); err == nil || !strings.Contains(err.Error(), "/etc/osbc/tls/b.key") {
		t.Errorf("a missing key: %v", err)
	}
	put("b.key", ak)
	err := CheckProfile(root, profile, note)
	if !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "/etc/osbc/tls/b.crt") || !strings.Contains(err.Error(), "/etc/osbc/tls/b.key") {
		t.Errorf("a key of another certificate: %v", err)
	}
	put("b.key", bk)
	if err := CheckProfile(root, profile, note); err != nil {
		t.Errorf("%v", err)
	}
	if err := CheckProfile(root, "", note); err != nil {
		t.Errorf("no TLS: %v", err)
	}
	if len(notes) != 0 {
		t.Errorf("a warning about files that were judged: %v", notes)
	}
	put("b.key", []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	if err := CheckProfile(root, profile, note); err != nil || len(notes) != 1 || !strings.Contains(notes[0], "/etc/osbc/tls/b.key") || strings.Contains(notes[0], "AAAA") {
		t.Errorf("a key that cannot be judged: %v %v", err, notes)
	}
	// one that is not judged does not hide another that does not match
	put("a.key", []byte("-----BEGIN ODD-----\n"))
	put("b.key", ak)
	if err := CheckProfile(root, profile, note); !errors.Is(err, ErrMismatch) || len(notes) != 2 {
		t.Errorf("%v %v", err, notes)
	}
	put("a.key", nil)
	if err := CheckProfile(root, profile, note); !errors.Is(err, ErrNoBlock) || !strings.Contains(err.Error(), "/etc/osbc/tls/a.key") || len(notes) != 2 {
		t.Errorf("an empty key file: %v %v", err, notes)
	}
	put("a.key", ak)
	if err := os.Remove(filepath.Join(dir, "b.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "b.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckProfile(root, profile, note); err != nil || len(notes) != 3 {
		t.Errorf("a folder in the place of a key: %v %v", err, notes)
	}
}
