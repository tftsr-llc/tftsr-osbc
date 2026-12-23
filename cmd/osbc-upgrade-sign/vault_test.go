// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ed25519"
	"crypto/rand"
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
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": v.kind, "latest_version": 2, "keys": map[string]any{
				"1": map[string]any{"public_key": base64.StdEncoding.EncodeToString(make([]byte, 32))},
				"2": map[string]any{"public_key": base64.StdEncoding.EncodeToString(v.pub)}}}})
		case "POST /v1/osbc-transit/sign/osbc-release":
			var in struct{ Input string }
			_ = json.NewDecoder(r.Body).Decode(&in)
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
		"a redirect":      {set: func(_ *testing.T, v *fakeVault) { v.sign = func([]byte) (int, string) { return 307, "" } }},
		"no encryption":   {set: func(t *testing.T, _ *fakeVault) { t.Setenv("VAULT_ADDR", "http://127.0.0.1:1") }},
	} {
		t.Run(name, func(t *testing.T) {
			v := startVault(t)
			iso, sig := medium(t)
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
