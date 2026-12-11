// SPDX-License-Identifier: AGPL-3.0-only

package i3log

import (
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
)

// testSigner makes an Ed448 key and a certificate for it (Go's x509 cannot sign with Ed448, so the certificate is assembled by hand).
type testSigner struct {
	pub     ed448.PublicKey
	priv    ed448.PrivateKey
	certDER []byte
}

type certOpts struct {
	NotBefore, NotAfter time.Time
	Subject, Issuer     string
	NoKeyUsage          bool
	SKI, AKI            []byte
}

func newTestSigner(t testing.TB, notAfter time.Time) *testSigner {
	t.Helper()
	return newTestSignerOpts(t, certOpts{NotAfter: notAfter})
}

func newTestSignerOpts(t testing.TB, o certOpts) *testSigner {
	t.Helper()
	if o.NotBefore.IsZero() {
		o.NotBefore = time.Now().Add(-time.Hour)
	}
	if o.Subject == "" {
		o.Subject = "osbc-test-signer"
	}
	if o.Issuer == "" {
		o.Issuer = o.Subject
	}
	notAfter := o.NotAfter
	pub, priv, err := ed448.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	alg := pkix.AlgorithmIdentifier{Algorithm: oidEd448}
	name, _ := asn1.Marshal(pkix.Name{CommonName: o.Subject}.ToRDNSequence())
	issuer, _ := asn1.Marshal(pkix.Name{CommonName: o.Issuer}.ToRDNSequence())
	var exts []pkix.Extension
	if !o.NoKeyUsage {
		exts = append(exts, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: []byte{0x03, 0x02, 0x07, 0x80}})
	}
	if o.SKI != nil {
		v, _ := asn1.Marshal(o.SKI)
		exts = append(exts, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 14}, Value: v})
	}
	if o.AKI != nil {
		v, _ := asn1.Marshal(struct {
			ID []byte `asn1:"tag:0"`
		}{o.AKI})
		exts = append(exts, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: v})
	}
	type validity struct{ NotBefore, NotAfter time.Time }
	type spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	type tbsCert struct {
		Version   int `asn1:"explicit,tag:0"`
		Serial    *big.Int
		SigAlg    pkix.AlgorithmIdentifier
		Issuer    asn1.RawValue
		Validity  validity
		Subject   asn1.RawValue
		PublicKey spki
		Exts      []pkix.Extension `asn1:"explicit,optional,tag:3"`
	}
	tbs, err := asn1.Marshal(tbsCert{Version: 2, Serial: big.NewInt(7), SigAlg: alg, Issuer: asn1.RawValue{FullBytes: issuer}, Subject: asn1.RawValue{FullBytes: name},
		Validity:  validity{o.NotBefore.UTC().Truncate(time.Second), notAfter.UTC().Truncate(time.Second)},
		PublicKey: spki{alg, asn1.BitString{Bytes: pub, BitLength: len(pub) * 8}}, Exts: exts})
	if err != nil {
		t.Fatal(err)
	}
	sig := ed448.Sign(priv, tbs, "")
	der, err := asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, alg, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	return &testSigner{pub: pub, priv: priv, certDER: der}
}

func (s *testSigner) keyPEM() []byte {
	inner, _ := asn1.Marshal(s.priv.Seed())
	der, _ := asn1.Marshal(struct {
		Version int
		Alg     pkix.AlgorithmIdentifier
		Key     []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: oidEd448}, inner})
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func certPEM(ders ...[]byte) []byte {
	var out []byte
	for _, d := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	return out
}

func thumbOfDER(der []byte) string {
	h := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func writeFiles(t *testing.T, s *testSigner, extra ...[]byte) (keyFile, chainFile string) {
	t.Helper()
	dir := t.TempDir()
	keyFile, chainFile = filepath.Join(dir, "key.pem"), filepath.Join(dir, "chain.pem")
	if err := os.WriteFile(keyFile, s.keyPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chainFile, certPEM(append([][]byte{s.certDER}, extra...)...), 0o644); err != nil { //nolint:gosec // a certificate
		t.Fatal(err)
	}
	return
}

func testEvent(t testing.TB) *Event {
	t.Helper()
	b, _ := NewBody("INVITE sip:911@x SIP/2.0\r\n")
	e, err := NewCallSignalingMessage(common(), Incoming, b)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type flatJWS struct{ Protected, Payload, Signature string }

func parseFlat(t *testing.T, j JWS) (flatJWS, map[string]any) {
	t.Helper()
	var f flatJWS
	dec := json.NewDecoder(strings.NewReader(string(j.Bytes())))
	dec.DisallowUnknownFields()
	var raw map[string]string
	if err := dec.Decode(&raw); err != nil {
		t.Fatalf("not flat JWS JSON: %v", err)
	}
	if len(raw) != 3 {
		t.Fatalf("members: %v", raw)
	}
	f = flatJWS{raw["protected"], raw["payload"], raw["signature"]}
	hb, err := base64.RawURLEncoding.Strict().DecodeString(f.Protected)
	if err != nil {
		t.Fatal(err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(hb, &hdr); err != nil {
		t.Fatal(err)
	}
	return f, hdr
}

func TestUnsignedJWS(t *testing.T) {
	e := testEvent(t)
	j, err := Encode(e, AlgNone, nil)
	if err != nil {
		t.Fatal(err)
	}
	f, hdr := parseFlat(t, j)
	if len(hdr) != 1 || hdr["alg"] != "none" || f.Signature != "" {
		t.Errorf("header %v signature %q", hdr, f.Signature)
	}
	p, _ := e.Payload()
	if f.Payload != base64.RawURLEncoding.EncodeToString(p) {
		t.Error("payload is not the event's, unpadded base64url")
	}
}

func TestSignedJWSByValueVerifies(t *testing.T) {
	s := newTestSigner(t, time.Now().Add(24*time.Hour))
	extra := newTestSigner(t, time.Now().Add(24*time.Hour))
	key, chain := writeFiles(t, s, extra.certDER)
	sg, err := LoadSigner(SignerConfig{KeyFile: key, ChainFile: chain})
	if err != nil {
		t.Fatal(err)
	}
	j, err := Encode(testEvent(t), AlgEdDSA, sg)
	if err != nil {
		t.Fatal(err)
	}
	f, hdr := parseFlat(t, j)
	if hdr["alg"] != "EdDSA" || hdr["x5t#256"] != thumbOfDER(s.certDER) || hdr["x5u"] != nil {
		t.Errorf("header %v", hdr)
	}
	x5c, _ := hdr["x5c"].([]any)
	if len(x5c) != 2 || x5c[0] != base64.StdEncoding.EncodeToString(s.certDER) || x5c[1] != base64.StdEncoding.EncodeToString(extra.certDER) {
		t.Errorf("x5c is the chain, leaf first, in standard base64: %v", x5c)
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(f.Signature)
	if err != nil || !ed448.Verify(s.pub, []byte(f.Protected+"."+f.Payload), sig, "") {
		t.Errorf("the signature does not verify over protected.payload: %v", err)
	}
}

func TestSignedJWSByReference(t *testing.T) {
	s := newTestSigner(t, time.Now().Add(24*time.Hour))
	key, chain := writeFiles(t, s)
	sg, err := LoadSigner(SignerConfig{KeyFile: key, ChainFile: chain, X5U: "https://pki.example.net/osbc/signer.pem"})
	if err != nil {
		t.Fatal(err)
	}
	j, err := Encode(testEvent(t), AlgEdDSA, sg)
	if err != nil {
		t.Fatal(err)
	}
	f, hdr := parseFlat(t, j)
	if hdr["x5u"] != "https://pki.example.net/osbc/signer.pem" || hdr["x5t#256"] != thumbOfDER(s.certDER) || hdr["x5c"] != nil || len(hdr) != 3 {
		t.Errorf("header %v", hdr)
	}
	sig, _ := base64.RawURLEncoding.Strict().DecodeString(f.Signature)
	if !ed448.Verify(s.pub, []byte(f.Protected+"."+f.Payload), sig, "") {
		t.Error("does not verify")
	}
}

func TestEncodeRefusals(t *testing.T) {
	if _, err := Encode(testEvent(t), AlgEdDSA, nil); err == nil {
		t.Error("signed without a signer")
	}
	if _, err := Encode(testEvent(t), "HS256", nil); err == nil {
		t.Error("an algorithm other than EdDSA and none")
	}
	if _, err := Encode(nil, AlgNone, nil); err == nil {
		t.Error("no event")
	}
	if _, err := Encode(&Event{}, AlgNone, nil); err == nil {
		t.Error("an empty event")
	}
}

func TestJWSPrintsRedacted(t *testing.T) {
	j, _ := Encode(testEvent(t), AlgNone, nil)
	for _, o := range []string{j.String(), fmt.Sprintf("%v %+v %#v %s %q", j, j, j, j, j), asJSON(t, j)} {
		if strings.Contains(o, "payload") || strings.Contains(o, "eyJ") {
			t.Errorf("leaks: %s", o)
		}
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLoadSignerRefusals(t *testing.T) {
	good := newTestSigner(t, time.Now().Add(24*time.Hour))
	other := newTestSigner(t, time.Now().Add(24*time.Hour))
	expired := newTestSigner(t, time.Now().Add(-time.Minute))
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	k, c := write("k", good.keyPEM()), write("c", certPEM(good.certDER))
	many := certPEM(slices.Repeat([][]byte{good.certDER}, maxChain+1)...)
	rsaKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x00}})
	cases := map[string]SignerConfig{
		"key missing":           {KeyFile: filepath.Join(dir, "none"), ChainFile: c},
		"chain missing":         {KeyFile: k, ChainFile: filepath.Join(dir, "none")},
		"key is garbage":        {KeyFile: write("g", []byte("junk")), ChainFile: c},
		"key is not Ed448":      {KeyFile: write("r", rsaKey), ChainFile: c},
		"chain is garbage":      {KeyFile: k, ChainFile: write("gc", []byte("junk"))},
		"chain has no cert":     {KeyFile: k, ChainFile: write("ec", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}))},
		"chain too long":        {KeyFile: k, ChainFile: write("many", many)},
		"key and cert mismatch": {KeyFile: k, ChainFile: write("oc", certPEM(other.certDER))},
		"expired":               {KeyFile: write("ek", expired.keyPEM()), ChainFile: write("ecert", certPEM(expired.certDER))},
		"x5u over http":         {KeyFile: k, ChainFile: c, X5U: "http://pki.example.net/s.pem"},
		"x5u with credentials":  {KeyFile: k, ChainFile: c, X5U: "https://u:p@pki.example.net/s.pem"}, //nolint:gosec // a refused URL
		"x5u not a url":         {KeyFile: k, ChainFile: c, X5U: "pki"},
		"x5u with a fragment":   {KeyFile: k, ChainFile: c, X5U: "https://pki.example.net/s.pem#x"},
		"x5u too long":          {KeyFile: k, ChainFile: c, X5U: "https://pki.example.net/" + strings.Repeat("a", 3000)},
		"key file too big":      {KeyFile: write("big", make([]byte, maxKeyFile+1)), ChainFile: c},
	}
	for name, cfg := range cases {
		if _, err := LoadSigner(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), dir) {
			t.Errorf("%s: the error names a path: %v", name, err)
		}
	}
	s, err := LoadSigner(SignerConfig{KeyFile: k, ChainFile: c})
	if err != nil {
		t.Fatal(err)
	}
	if s.Thumbprint() != thumbOfDER(good.certDER) || s.NotAfter().Before(time.Now()) {
		t.Errorf("thumbprint %s notAfter %v", s.Thumbprint(), s.NotAfter())
	}
	if strings.Contains(asJSON(t, s)+s.String(), "PRIVATE") {
		t.Error("the signer prints its key")
	}
}

func TestLoadSignerAcceptsAnECDSAChainMember(t *testing.T) {
	// a chain may hold a CA of another key type: only the leaf must be Ed448
	good := newTestSignerOpts(t, certOpts{NotAfter: time.Now().Add(time.Hour), Issuer: "test ca"})
	ca := mustSelfSignedP256(t)
	key, chain := writeFiles(t, good, ca)
	if _, err := LoadSigner(SignerConfig{KeyFile: key, ChainFile: chain}); err != nil {
		t.Fatal(err)
	}
}

func TestVersionsPolicy(t *testing.T) {
	cases := []struct {
		name, body string
		want       []string
		err        bool
	}{
		{"both", `{"fingerprint":"x","versions":[{"major":1,"minor":2,"vendor":"v","serviceInfo":{"requiredAlgorithms":["EdDSA","none"]}}]}`, []string{"EdDSA", "none"}, false},
		{"only none", `{"versions":[{"major":1,"minor":0,"serviceInfo":{"requiredAlgorithms":["none"]}}]}`, []string{"none"}, false},
		{"unknown ignored", `{"versions":[{"major":1,"minor":0,"serviceInfo":{"requiredAlgorithms":["ES256","EdDSA","eddsa"]}}]}`, []string{"EdDSA"}, false},
		{"the highest version wins", `{"versions":[{"major":1,"minor":0,"serviceInfo":{"requiredAlgorithms":["none"]}},{"major":2,"minor":0,"serviceInfo":{"requiredAlgorithms":["EdDSA"]}},{"major":1,"minor":9,"serviceInfo":{"requiredAlgorithms":["none"]}}]}`, []string{"EdDSA"}, false},
		{"a version without the list is skipped", `{"versions":[{"major":3,"minor":0,"serviceInfo":{}},{"major":1,"minor":0,"serviceInfo":{"requiredAlgorithms":["none"]}}]}`, []string{"none"}, false},
		{"no list", `{"versions":[{"major":1,"minor":0,"serviceInfo":{}}]}`, nil, true},
		{"nothing we know", `{"versions":[{"major":1,"minor":0,"serviceInfo":{"requiredAlgorithms":["ES256"]}}]}`, nil, true},
		{"empty list", `{"versions":[{"major":1,"minor":0,"serviceInfo":{"requiredAlgorithms":[]}}]}`, nil, true},
		{"no versions", `{"versions":[]}`, nil, true},
		{"not an object", `[]`, nil, true},
		{"not json", `<html>`, nil, true},
		{"wrong types", `{"versions":[{"major":"1","serviceInfo":{"requiredAlgorithms":"EdDSA"}}]}`, nil, true},
		{"trailing data", `{"versions":[{"major":1,"minor":0,"serviceInfo":{"requiredAlgorithms":["none"]}}]} {}`, nil, true},
	}
	for _, c := range cases {
		p, err := ParseVersions([]byte(c.body))
		if (err != nil) != c.err || !slices.Equal(p.Algorithms, c.want) {
			t.Errorf("%s: %v %v", c.name, p.Algorithms, err)
		}
	}
	// a hostile answer is bounded
	many := `{"versions":[{"major":1,"minor":0,"serviceInfo":{"requiredAlgorithms":[` + strings.Repeat(`"none",`, 5000) + `"none"]}}]}`
	if p, err := ParseVersions([]byte(many)); err == nil && len(p.Algorithms) > 2 {
		t.Errorf("%d algorithms kept", len(p.Algorithms))
	}
}

func TestChooseAlgorithm(t *testing.T) {
	both, onlyNone, onlySigned := Policy{[]string{"EdDSA", "none"}}, Policy{[]string{"none"}}, Policy{[]string{"EdDSA"}}
	for _, c := range []struct {
		p       Policy
		haveKey bool
		want    string
		err     bool
	}{
		{both, true, "EdDSA", false}, {both, false, "none", false}, {onlyNone, true, "none", false}, {onlyNone, false, "none", false},
		{onlySigned, true, "EdDSA", false}, {onlySigned, false, "", true}, {Policy{}, true, "", true},
	} {
		got, err := c.p.Choose(c.haveKey)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%v key=%v: %q %v", c.p.Algorithms, c.haveKey, got, err)
		}
		if err != nil && !errors.Is(err, ErrNoAlgorithm) {
			t.Errorf("error is not ErrNoAlgorithm: %v", err)
		}
	}
}

func FuzzParseVersions(f *testing.F) {
	f.Add(`{"versions":[{"major":1,"minor":2,"serviceInfo":{"requiredAlgorithms":["EdDSA","none"]}}]}`)
	f.Add(`{"versions":[{"serviceInfo":{"requiredAlgorithms":[null,1,{}]}}]}`)
	f.Add(`[[[[[[[[`)
	f.Fuzz(func(t *testing.T, in string) {
		p, err := ParseVersions([]byte(in))
		if err != nil {
			return
		}
		if len(p.Algorithms) == 0 || len(p.Algorithms) > 2 {
			t.Fatalf("algorithms %v", p.Algorithms)
		}
		for _, a := range p.Algorithms {
			if a != AlgEdDSA && a != AlgNone {
				t.Fatalf("algorithm %q", a)
			}
		}
		if _, err := p.Choose(true); err != nil {
			t.Fatalf("an accepted policy cannot be used: %v", err)
		}
	})
}

func TestLoadSignerChecksTheChain(t *testing.T) {
	soon := time.Now().Add(time.Hour)
	ski, aki := []byte("key-id-of-the-ca"), []byte("another-key-id!!")
	load := func(leaf *testSigner, rest ...*testSigner) error {
		dir := t.TempDir()
		var ders [][]byte
		for _, r := range rest {
			ders = append(ders, r.certDER)
		}
		k, c := filepath.Join(dir, "k"), filepath.Join(dir, "c")
		_ = os.WriteFile(k, leaf.keyPEM(), 0o600)
		_ = os.WriteFile(c, certPEM(append([][]byte{leaf.certDER}, ders...)...), 0o644) //nolint:gosec // a certificate
		_, err := LoadSigner(SignerConfig{KeyFile: k, ChainFile: c})
		return err
	}
	ca := newTestSignerOpts(t, certOpts{NotAfter: soon, Subject: "CA", SKI: ski})
	if err := load(newTestSignerOpts(t, certOpts{NotAfter: soon, Subject: "leaf", Issuer: "CA", AKI: ski}), ca); err != nil {
		t.Errorf("a linked chain: %v", err)
	}
	for name, err := range map[string]error{
		"wrong issuer name":      load(newTestSignerOpts(t, certOpts{NotAfter: soon, Subject: "leaf", Issuer: "Other"}), ca),
		"key identifiers differ": load(newTestSignerOpts(t, certOpts{NotAfter: soon, Subject: "leaf", Issuer: "CA", AKI: aki}), ca),
		"leaf not yet valid":     load(newTestSignerOpts(t, certOpts{NotBefore: time.Now().Add(time.Hour), NotAfter: time.Now().Add(2 * time.Hour)})),
		"leaf without key usage": load(newTestSignerOpts(t, certOpts{NotAfter: soon, NoKeyUsage: true})),
		"intermediate expired":   load(newTestSignerOpts(t, certOpts{NotAfter: soon, Subject: "leaf", Issuer: "CA"}), newTestSignerOpts(t, certOpts{NotAfter: time.Now().Add(-time.Minute), Subject: "CA"})),
		"intermediate not yet":   load(newTestSignerOpts(t, certOpts{NotAfter: soon, Subject: "leaf", Issuer: "CA"}), newTestSignerOpts(t, certOpts{NotBefore: time.Now().Add(time.Hour), NotAfter: time.Now().Add(2 * time.Hour), Subject: "CA"})),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadSignerChecksTheKeyFile(t *testing.T) {
	s := newTestSigner(t, time.Now().Add(time.Hour))
	dir := t.TempDir()
	chain := filepath.Join(dir, "c")
	_ = os.WriteFile(chain, certPEM(s.certDER), 0o644) //nolint:gosec // a certificate
	key := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, s.keyPEM(), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, mode)
		return p
	}
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o640: true, 0o644: false, 0o604: false, 0o660: false, 0o620: false, 0o666: false} {
		_, err := LoadSigner(SignerConfig{KeyFile: key("k"+mode.String(), mode), ChainFile: chain})
		if (err == nil) != ok {
			t.Errorf("mode %v: %v", mode, err)
		}
	}
	// a symlink to a good file is fine (a Kubernetes secret mount is made of them), a symlink to a loose one is not; a directory is not a key
	if err := os.Symlink(key("real", 0o600), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(SignerConfig{KeyFile: filepath.Join(dir, "link"), ChainFile: chain}); err != nil {
		t.Errorf("symlink to a 0600 key: %v", err)
	}
	if err := os.Symlink(key("loose", 0o644), filepath.Join(dir, "looselink")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(SignerConfig{KeyFile: filepath.Join(dir, "looselink"), ChainFile: chain}); err == nil {
		t.Error("a symlink to a world-readable key was accepted")
	}
	if _, err := LoadSigner(SignerConfig{KeyFile: dir, ChainFile: chain}); err == nil {
		t.Error("a directory was read as a key")
	}
}
