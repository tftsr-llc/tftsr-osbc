// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

const testToken = "test-token-value"

// fakeVault answers the two calls of the transit engine as Vault does. sign may be replaced to answer something else.
type fakeVault struct {
	pub  ed25519.PublicKey
	sign func(msg []byte) (int, string)
	kind string
	key  map[string]any // more fields of the key
	ver  any            // the key_version of the last signing request
	seen []string
}

func startVault(t *testing.T) *fakeVault {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v := &fakeVault{pub: pub, kind: "ed25519"}
	v.sign = func(msg []byte) (int, string) {
		return 200, `{"data":{"signature":"vault:v1:` + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)) + `"}}`
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v.seen = append(v.seen, r.Method+" "+r.URL.Path)
		if r.Header.Get("X-Vault-Token") != testToken {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/osbc-transit/keys/osbc-release":
			d := map[string]any{"type": v.kind, "latest_version": 2, "keys": map[string]any{
				"1": map[string]any{"public_key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))},
				"2": map[string]any{"public_key": base64.StdEncoding.EncodeToString(v.pub)},
				"3": map[string]any{"public_key": base64.StdEncoding.EncodeToString(make([]byte, 32))}}}
			for k, x := range v.key {
				d[k] = x
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": d})
		case "POST /v1/osbc-transit/sign/osbc-release":
			var in struct {
				Input   string `json:"input"`
				Version any    `json:"key_version"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			v.ver = in.Version
			msg, _ := base64.StdEncoding.DecodeString(in.Input)
			code, body := v.sign(msg)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	old := vaultClient
	t.Cleanup(func() { vaultClient = old })
	c := srv.Client()
	c.CheckRedirect = vaultClient.CheckRedirect
	vaultClient = c
	t.Setenv("VAULT_ADDR", srv.URL)
	t.Setenv("VAULT_TOKEN", testToken)
	return v
}

func medium(t *testing.T) (iso, sig string) {
	t.Helper()
	iso = filepath.Join(t.TempDir(), "iso")
	if err := os.MkdirAll(filepath.Join(iso, "repo"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(iso, "repo/a.rpm"), []byte("aaa"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if code, out := do(t, "manifest", "-iso", iso, "-version", "2.1.0", "-min-from", "2.0.0", "-arch", "x86_64", "-released", "2026-12-20"); code != 0 {
		t.Fatal(out)
	}
	return iso, filepath.Join(iso, upgrade.SignatureFile)
}

func pubFile(t *testing.T, k ed25519.PublicKey) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(p, []byte(hex.EncodeToString(k)+"\n"), 0o644); err != nil { //nolint:gosec // a public key
		t.Fatal(err)
	}
	return p
}

// The key service signs, and a host that trusts its public key accepts the medium.
func TestAKeyInVaultSignsAMediumTheHostAccepts(t *testing.T) {
	v := startVault(t)
	iso, _ := medium(t)
	pub := filepath.Join(t.TempDir(), "release.pub")
	if code, out := do(t, "pubkey", "-vault-key", "osbc-transit/osbc-release", "-pub", pub); code != 0 {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(pub); strings.TrimSpace(string(b)) != hex.EncodeToString(v.pub) { //nolint:gosec // a test file
		t.Fatalf("not the latest public key: %s", b)
	}
	code, out := do(t, "sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pub)
	if code != 0 {
		t.Fatal(out)
	}
	if _, err := upgrade.Open(iso, []ed25519.PublicKey{v.pub}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, testToken) {
		t.Error("the token was printed")
	}
}

// A medium that may carry the keys of development never gets the signature of the release key, and Vault is not asked for it.
func TestVaultDoesNotSignATestMedium(t *testing.T) {
	v := startVault(t)
	iso, sig := medium(t)
	if code, out := do(t, "manifest", "-iso", iso, "-version", "2.1.0", "-min-from", "2.0.0", "-arch", "x86_64", "-released", "2026-12-20", "-test"); code != 0 {
		t.Fatal(out)
	}
	code, out := do(t, "sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pubFile(t, v.pub))
	if code == 0 || !strings.Contains(out, "test medium") {
		t.Errorf("%d %s", code, out)
	}
	if _, err := os.Lstat(sig); err == nil {
		t.Error("a signature was left")
	}
	d := t.TempDir()
	key := filepath.Join(d, "k")
	if code, out := do(t, "genkey", "-key", key, "-pub", filepath.Join(d, "k.pub")); code != 0 {
		t.Fatal(out)
	}
	if code, out := do(t, "sign", "-iso", iso, "-key", key); code != 0 || !strings.Contains(out, "test medium") {
		t.Errorf("with a key in a file: %d %s", code, out)
	}
}

// Whatever goes wrong, no signature is left and the token is not shown.
func TestVaultSigningLeavesNoSignatureWhenItIsNotTheExpectedOne(t *testing.T) {
	other, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		set func(*testing.T, *fakeVault)
		pub ed25519.PublicKey
	}{
		"another key than the pinned one": {pub: other},
		"a signature of another key": {set: func(_ *testing.T, v *fakeVault) {
			v.sign = func(m []byte) (int, string) {
				return 200, `{"data":{"signature":"vault:v1:` + base64.StdEncoding.EncodeToString(ed25519.Sign(otherPriv, m)) + `"}}`
			}
		}},
		"no signature": {set: func(_ *testing.T, v *fakeVault) { v.sign = func([]byte) (int, string) { return 200, `{"data":{}}` } }},
		"another format": {set: func(_ *testing.T, v *fakeVault) {
			v.sign = func([]byte) (int, string) { return 200, `{"data":{"signature":"v1:AAAA"}}` }
		}},
		"an error": {set: func(_ *testing.T, v *fakeVault) {
			v.sign = func([]byte) (int, string) { return 500, `{"errors":["sealed"]}` }
		}},
		"a refused token": {set: func(t *testing.T, _ *fakeVault) { t.Setenv("VAULT_TOKEN", "wrong-token-value") }},
		"no token":        {set: func(t *testing.T, _ *fakeVault) { t.Setenv("VAULT_TOKEN", "") }},
	} {
		t.Run(name, func(t *testing.T) {
			v := startVault(t)
			iso, sig := medium(t)
			if err := os.WriteFile(sig, []byte("of an earlier run"), 0o644); err != nil { //nolint:gosec // a test tree
				t.Fatal(err)
			}
			if c.set != nil {
				c.set(t, v)
			}
			k := v.pub
			if c.pub != nil {
				k = c.pub
			}
			code, out := do(t, "sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pubFile(t, k))
			if code == 0 {
				t.Error("it was signed")
			}
			if _, err := os.Stat(sig); err == nil {
				t.Error("a signature was left")
			}
			if name == "no token" && len(v.seen) != 0 {
				t.Errorf("Vault was asked without a token: %v", v.seen)
			}
			if strings.Contains(out, testToken) || strings.Contains(out, "wrong-token-value") {
				t.Errorf("the token was printed: %s", out)
			}
		})
	}
}

// A tree that is not the manifest's is refused before the key service is asked: no signature of it exists anywhere.
func TestVaultIsNotAskedToSignATreeThatChanged(t *testing.T) {
	v := startVault(t)
	iso, _ := medium(t)
	if err := os.WriteFile(filepath.Join(iso, "repo/a.rpm"), []byte("changed"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if code, _ := do(t, "sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pubFile(t, v.pub)); code == 0 {
		t.Error("it was signed")
	}
	if len(v.seen) != 0 {
		t.Errorf("the key service was asked: %v", v.seen)
	}
}

func TestTheFlagsOfVaultSigning(t *testing.T) {
	v := startVault(t)
	iso, _ := medium(t)
	pub := pubFile(t, v.pub)
	for _, args := range [][]string{
		{"sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release"},
		{"sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pub, "-key", "x"},
		{"sign", "-iso", iso, "-vault-key", "osbc-transit", "-pub", pub},
		{"sign", "-iso", iso, "-vault-key", "osbc-transit/../sys", "-pub", pub},
		{"sign", "-iso", iso, "-vault-key", "a/b?c", "-pub", pub},
		{"pubkey", "-vault-key", "osbc-transit/osbc-release"},
	} {
		if code, out := do(t, args...); code == 0 {
			t.Errorf("%v: accepted: %s", args, out)
		}
	}
	v.kind = "ecdsa-p256"
	if code, _ := do(t, "pubkey", "-vault-key", "osbc-transit/osbc-release", "-pub", filepath.Join(t.TempDir(), "p")); code == 0 {
		t.Error("a key of another kind was taken")
	}
}

// A signature of an earlier run does not survive a run that fails, with a key file as with Vault, nor a new manifest.
func TestAnOldSignatureDoesNotSurvive(t *testing.T) {
	v := startVault(t)
	iso, sig := medium(t)
	pub := pubFile(t, v.pub)
	d := t.TempDir()
	priv := filepath.Join(d, "r.key")
	if code, out := do(t, "genkey", "-key", priv, "-pub", filepath.Join(d, "r.pub")); code != 0 {
		t.Fatal(out)
	}
	vault := []string{"sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pub}
	signed := func() {
		t.Helper()
		if code, out := do(t, vault...); code != 0 {
			t.Fatal(out)
		}
	}
	gone := func(what string) {
		t.Helper()
		if _, err := os.Stat(sig); err == nil {
			t.Errorf("%s: the old signature is still there", what)
		}
	}
	signed()
	if code, out := do(t, "manifest", "-iso", iso, "-version", "2.1.0", "-min-from", "2.0.0", "-arch", "x86_64", "-released", "2026-12-20"); code != 0 {
		t.Fatal(out)
	}
	gone("a new manifest")
	if err := os.WriteFile(sig+".new", []byte("of a run that was killed"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	signed()
	if code, _ := do(t, "manifest", "-iso", iso, "-version", "bad", "-min-from", "2.0.0", "-arch", "x86_64", "-released", "2026-12-20"); code == 0 {
		t.Error("a bad version was written")
	}
	if _, err := os.Stat(sig); err != nil {
		t.Error("a manifest that was not written took the signature of the one that is there")
	}
	signed()
	good := v.sign
	v.sign = func([]byte) (int, string) { return 500, "" }
	if code, _ := do(t, vault...); code == 0 {
		t.Error("it was signed")
	}
	gone("an error of Vault")
	v.sign = good
	signed()
	if err := os.WriteFile(filepath.Join(iso, "repo/a.rpm"), []byte("changed"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if code, _ := do(t, "sign", "-iso", iso, "-key", priv); code == 0 {
		t.Error("a changed tree was signed")
	}
	gone("a changed tree and a key file")
	left, _ := filepath.Glob(filepath.Join(iso, "*sig*"))
	if len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// The token goes to the server that was named: not to one it points at, and not over a connection without encryption.
func TestTheTokenGoesToNoOtherServer(t *testing.T) {
	for _, how := range []string{"redirect", "http", "user", "path", "query", "fragment", "namespace"} {
		t.Run(how, func(t *testing.T) {
			v := startVault(t)
			iso, _ := medium(t)
			hits := 0
			h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++; w.WriteHeader(500) })
			other := httptest.NewUnstartedServer(h)
			if how == "http" {
				other.Start()
			} else {
				other.StartTLS()
			}
			t.Cleanup(other.Close)
			addr := os.Getenv("VAULT_ADDR")
			switch how {
			case "redirect":
				pool := x509.NewCertPool() // the client trusts both servers: only the rule about redirects keeps it away
				pool.AddCert(other.Certificate())
				first := httptest.NewTLSServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
				t.Cleanup(first.Close)
				pool.AddCert(first.Certificate())
				vaultClient.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
				addr = first.URL
			case "http":
				addr = other.URL
			case "user":
				addr = strings.Replace(addr, "https://", "https://a:b@", 1)
			case "path":
				addr += "/some/prefix"
			case "query":
				addr += "/?q=1"
			case "fragment":
				addr += "/#f"
			case "namespace":
				t.Setenv("VAULT_NAMESPACE", "team")
			}
			t.Setenv("VAULT_ADDR", addr)
			if code, out := do(t, "sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pubFile(t, v.pub)); code == 0 {
				t.Error("it was signed")
			} else if how == "http" && !strings.Contains(out, "must be an https address") {
				t.Errorf("not refused for its scheme: %s", out)
			}
			if hits != 0 || len(v.seen) != 0 {
				t.Errorf("a request was sent: %d, %v", hits, v.seen)
			}
		})
	}
}

// After a rotation the medium that brings the new key to the hosts must still be signed with the old version.
func TestAVersionOfTheKeyCanBeNamed(t *testing.T) {
	v := startVault(t)
	iso, _ := medium(t)
	if code, out := do(t, "sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-key-version", "2", "-pub", pubFile(t, v.pub)); code != 0 {
		t.Fatal(out)
	}
	if v.ver != float64(2) {
		t.Errorf("version asked for: %v", v.ver)
	}
	p := filepath.Join(t.TempDir(), "old.pub")
	if code, out := do(t, "pubkey", "-vault-key", "osbc-transit/osbc-release", "-key-version", "1", "-pub", p); code != 0 {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(p); strings.TrimSpace(string(b)) != strings.Repeat("07", 32) { //nolint:gosec // a test file
		t.Errorf("not version 1: %s", b)
	}
	for _, n := range []string{"3", "9", "-1"} { // a key of zeros, one that is not there, no version
		if code, _ := do(t, "pubkey", "-vault-key", "osbc-transit/osbc-release", "-key-version", n, "-pub", filepath.Join(t.TempDir(), "x")); code == 0 {
			t.Errorf("version %s was taken", n)
		}
	}
	if code, _ := do(t, "sign", "-iso", iso, "-key", "x", "-key-version", "2"); code == 0 {
		t.Error("a version with a key file was taken")
	}
}

// A key that can leave Vault is not one the hosts are told to trust.
func TestAKeyThatCanBeExportedIsRefused(t *testing.T) {
	v := startVault(t)
	for _, f := range []string{"exportable", "allow_plaintext_backup"} {
		v.key = map[string]any{f: true}
		if code, _ := do(t, "pubkey", "-vault-key", "osbc-transit/osbc-release", "-pub", filepath.Join(t.TempDir(), "p")); code == 0 {
			t.Errorf("%s: taken", f)
		}
	}
}

// What is no plain, small file is not read, and Vault is not asked.
func TestOnlyPlainFilesAreSigned(t *testing.T) {
	v := startVault(t)
	iso, _ := medium(t)
	m := filepath.Join(iso, upgrade.ManifestFile)
	pub := pubFile(t, v.pub)
	if err := os.Rename(m, m+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(m+".real", m); err != nil {
		t.Fatal(err)
	}
	if code, _ := do(t, "sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pub); code == 0 {
		t.Error("a linked manifest was signed")
	}
	iso, _ = medium(t)
	for name, body := range map[string]string{"zeros": strings.Repeat("0", 64), "long": hex.EncodeToString(v.pub) + strings.Repeat("\n", 5000)} {
		if err := os.WriteFile(pub, []byte(body), 0o644); err != nil { //nolint:gosec // a public key
			t.Fatal(err)
		}
		if code, _ := do(t, "sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pub); code == 0 {
			t.Errorf("%s: the public key was taken", name)
		}
	}
	if len(v.seen) != 0 {
		t.Errorf("Vault was asked: %v", v.seen)
	}
}

// The operator sees what was signed, to compare it with the build and the log of Vault.
func TestSigningSaysWhatWasSigned(t *testing.T) {
	v := startVault(t)
	iso, _ := medium(t)
	b, err := os.ReadFile(filepath.Join(iso, upgrade.ManifestFile)) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	_, out := do(t, "sign", "-iso", iso, "-vault-key", "osbc-transit/osbc-release", "-pub", pubFile(t, v.pub))
	h := sha256.Sum256(b)
	for _, w := range []string{"2.1.0", "x86_64", hex.EncodeToString(h[:])} {
		if !strings.Contains(out, w) {
			t.Errorf("%q is not in %q", w, out)
		}
	}
}
