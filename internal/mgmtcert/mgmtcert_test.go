// SPDX-License-Identifier: AGPL-3.0-only

package mgmtcert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func names(t *testing.T, ss ...string) Names {
	t.Helper()
	var n Names
	for _, s := range ss {
		if err := n.Add(s); err != nil {
			t.Fatal(err)
		}
	}
	return n
}

func TestANameIsAnAddressOrADNSNameAndIsKeptOnce(t *testing.T) {
	n := names(t, "SBC-1.example.com", "sbc-1.example.com", "10.0.0.11", "::ffff:10.0.0.11", "10.0.0.20", "fd00::20")
	if got := n.String(); got != "sbc-1.example.com, 10.0.0.11, 10.0.0.20, fd00::20" {
		t.Errorf("%s", got)
	}
	for _, bad := range []string{"", "a b", "sbc_1", "-x", "x.", "10.0.0.20/24", "0.0.0.0", "224.0.0.1", "fe80::1%eth0", "999.1.1.1", "a\nb", strings.Repeat("a.", 130) + "a"} {
		if err := (&Names{}).Add(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestARequestNamesEverythingAndIsSignedByTheKey(t *testing.T) {
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Request(names(t, "sbc-1", "10.0.0.11", "10.0.0.20"), key)
	if err != nil {
		t.Fatal(err)
	}
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
		t.Fatalf("not one request: %s", b)
	}
	r, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || r.CheckSignature() != nil {
		t.Fatal(err)
	}
	if r.Subject.CommonName != "sbc-1" || len(r.DNSNames) != 1 || len(r.IPAddresses) != 2 || r.IPAddresses[1].String() != "10.0.0.20" {
		t.Errorf("%v %v %v", r.Subject, r.DNSNames, r.IPAddresses)
	}
	if _, err := Request(Names{}, key); err == nil {
		t.Error("a request with no name was made")
	}
}

func TestASelfSignedCertificateIsValidForEveryNameAndTrustsNothingElse(t *testing.T) {
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	b, err := SelfSigned(names(t, "sbc-1", "10.0.0.11", "10.0.0.20"), key, now)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	for _, h := range []string{"sbc-1", "10.0.0.11", "10.0.0.20"} {
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, DNSName: h}); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	if c.IsCA || c.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Error("the certificate may sign others")
	}
	if m := Missing(c, names(t, "sbc-1", "10.0.0.20", "10.0.0.12", "sbc-2")); strings.Join(m, " ") != "sbc-2 10.0.0.12" {
		t.Errorf("missing: %v", m)
	}
}

func TestAKeyIsMadeOnceClosedToOthersAndReadBack(t *testing.T) {
	p := filepath.Join(t.TempDir(), "api.key")
	k, made, err := Key(p, os.Geteuid())
	if err != nil || !made {
		t.Fatal(made, err)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode(), err)
	}
	again, made, err := Key(p, os.Geteuid())
	if err != nil || made || !again.Public().(*ecdsa.PublicKey).Equal(k.Public()) {
		t.Fatal("the key was not kept", made, err)
	}
	// the pair works in a TLS server
	crt, err := SelfSigned(names(t, "10.0.0.20"), again, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := os.ReadFile(p) //nolint:gosec // the test's own file
	if _, err := tls.X509KeyPair(crt, kb); err != nil {
		t.Error(err)
	}
}

func TestAKeyFileThatIsNotSafeIsRefusedAndLeftAlone(t *testing.T) {
	d := t.TempDir()
	good := filepath.Join(d, "good.key")
	if _, _, err := Key(good, os.Geteuid()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Key(good, os.Geteuid()+1); err == nil {
		t.Error("a key of another user was used")
	}
	link := filepath.Join(d, "link.key")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(d, "dangling.key")
	if err := os.Symlink(filepath.Join(d, "elsewhere"), dangling); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(d, "open.key")
	b, _ := os.ReadFile(good)                            //nolint:gosec // the test's own file
	if err := os.WriteFile(open, b, 0o600); err != nil { //nolint:gosec // the test's own folder
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o640); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	junk := filepath.Join(d, "junk.key")
	if err := os.WriteFile(junk, []byte("SECRETWORDS"), 0o600); err != nil {
		t.Fatal(err)
	}
	// an encrypted key first and the plain one after it: the service takes the first, and does not start
	enc := filepath.Join(d, "enc.key")
	if err := os.WriteFile(enc, append(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")}), b...), 0o600); err != nil { //nolint:gosec // the test's own folder
		t.Fatal(err)
	}
	for _, p := range []string{link, dangling, open, junk, enc, d} {
		_, _, err := Key(p, os.Geteuid())
		if err == nil {
			t.Errorf("%s was used", p)
		} else if strings.Contains(err.Error(), "SECRETWORDS") {
			t.Errorf("the content of the file is in the error: %v", err)
		}
	}
	if _, err := os.Lstat(filepath.Join(d, "elsewhere")); err == nil {
		t.Error("a key was written through a link")
	}
	if b, _ := os.ReadFile(junk); string(b) != "SECRETWORDS" { //nolint:gosec // the test's own file
		t.Error("the file was changed")
	}
}

func TestTheKeysThatOpenSSLWritesAreRead(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	eb, _ := x509.MarshalECPrivateKey(ek.(*ecdsa.PrivateKey))
	pb, _ := x509.MarshalPKCS8PrivateKey(rk)
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{6, 8, 42, 134, 72, 206, 61, 3, 1, 7}})
	for name, b := range map[string][]byte{
		"pkcs1": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}),
		"pkcs8": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pb}),
		"ec":    append(params, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: eb})...),
	} {
		p := filepath.Join(t.TempDir(), "k.key")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		k, made, err := Key(p, os.Geteuid())
		if err != nil || made {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, err := Request(names(t, "10.0.0.20"), k); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A key that cannot be finished leaves nothing behind, and a name that is taken meanwhile is not written over.
func TestAKeyIsPutInPlaceWholeOrNotAtAll(t *testing.T) {
	d := t.TempDir()
	files := func() (out []string) {
		es, _ := os.ReadDir(d)
		for _, e := range es {
			out = append(out, e.Name())
		}
		return out
	}
	if _, _, err := Key(filepath.Join(d, "api.key"), os.Geteuid()); err != nil || strings.Join(files(), " ") != "api.key" {
		t.Fatalf("%v %v", files(), err)
	}
	if os.Geteuid() != 0 { // the file cannot be given to another user: nothing is left under the name
		if _, _, err := Key(filepath.Join(d, "other.key"), os.Geteuid()+1); err == nil || strings.Join(files(), " ") != "api.key" {
			t.Errorf("%v %v", files(), err)
		}
	}
	before, _ := os.ReadFile(filepath.Join(d, "api.key")) //nolint:gosec // the test's own file
	if _, err := makeKey(filepath.Join(d, "api.key"), os.Geteuid()); err == nil {
		t.Error("a key that was there was written over")
	}
	after, _ := os.ReadFile(filepath.Join(d, "api.key")) //nolint:gosec // the test's own file
	if string(before) != string(after) || strings.Join(files(), " ") != "api.key" {
		t.Errorf("the key changed, or a temporary file is left: %v", files())
	}
}

func TestAPairIsWhatTheServiceStartsWith(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "api.key")
	key, _, err := Key(p, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	other, _ := newKey()
	crt, err := SelfSigned(names(t, "10.0.0.20"), key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := SelfSigned(names(t, "ca"), other, time.Now())
	usage := func(eku ...x509.ExtKeyUsage) []byte {
		c := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: eku}
		der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	join := func(bs ...[]byte) []byte { return bytes.Join(bs, nil) }
	for _, c := range []struct {
		name string
		pem  []byte
		n    int // how many certificates, 0: refused
	}{
		{"one", crt, 1},
		{"with a chain", join(crt, inter), 2},
		{"with the text openssl puts before a certificate", join([]byte("subject=CN = x\n"), crt), 1},
		{"no extended usage", usage(), 1},
		{"any usage", usage(x509.ExtKeyUsageAny), 1},
		{"for clients only", usage(x509.ExtKeyUsageClientAuth), 0},
		{"the chain first", join(inter, crt), 0},
		{"an intermediate cut short", join(crt, inter[:len(inter)/2]), 0},
		{"an intermediate with no first line", join(crt, inter[bytes.IndexByte(inter, 10)+1:]), 0},
		{"an intermediate that is not one", join(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})), 0},
		{"a key in the file", join(crt, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("SECRETWORDS")})), 0},
		{"nothing", nil, 0},
	} {
		chain, err := Pair(c.pem, p, os.Geteuid())
		if len(chain) != c.n || (err == nil) != (c.n > 0) {
			t.Errorf("%s: %d certificates, %v", c.name, len(chain), err)
		}
	}
}
