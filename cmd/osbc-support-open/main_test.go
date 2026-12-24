// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

const (
	testKey   = "../../internal/support/testdata/support-test.key"
	testToken = "test-token-value"
)

func bundle(t *testing.T, files ...[2]string) string {
	t.Helper()
	b, err := os.ReadFile("../../internal/support/testdata/support-test.pub")
	if err != nil {
		t.Fatal(err)
	}
	k, err := support.ParseKey(string(b))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "x.osbcsup")
	f, err := os.Create(p) //nolint:gosec // in a folder of the test
	if err != nil {
		t.Fatal(err)
	}
	s, err := support.Seal(f, k, "1.2.3", time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	a := support.NewArchive(s)
	for _, x := range files {
		w, err := a.Create(x[0])
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, x[1])
		_ = w.Close()
	}
	if a.Close() != nil || s.Close() != nil || f.Close() != nil {
		t.Fatal("close")
	}
	return p
}

var good = [][2]string{{"journal/osbc.txt", "a line\n"}, {"contents.json", `{"host":"sbc-1","product":"1.2.3","request":{"by":"alice","what":"no\u001b[2J sound"},"parts":[{"id":"journal","removed":3,"notes":["a note"]}]}`}}

func call(args ...string) (int, string, string) {
	var out, errw bytes.Buffer
	n := run(args, &out, &errw)
	return n, out.String(), errw.String()
}

func TestABundleIsOpenedWithTheTestKey(t *testing.T) {
	p, dir := bundle(t, good...), filepath.Join(t.TempDir(), "case")
	if n, out, errw := call("-info", p); n != 0 || !strings.Contains(out, "test-v1") || !strings.Contains(out, "1.2.3") {
		t.Fatal(out, errw)
	}
	n, out, errw := call("-test-key", testKey, "-out", dir, p)
	if n != 0 {
		t.Fatal(errw)
	}
	for _, want := range []string{"journal/osbc.txt", "sbc-1", "no?[2J sound", "journal: a note", "3 places were cut", "run nothing of it"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "journal/osbc.txt")); err != nil || string(b) != "a line\n" { //nolint:gosec // in a folder of the test
		t.Errorf("%q %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "contents.json")); fi.Mode().Perm() != 0o600 {
		t.Error(fi.Mode())
	}
	if n, _, errw := call("-test-key", testKey, "-out", dir, p); n != 1 || !strings.Contains(errw, "is there already") {
		t.Error(errw)
	}
}

func TestNothingIsWrittenOfABundleThatIsNotWhole(t *testing.T) {
	p, dir := bundle(t, good...), filepath.Join(t.TempDir(), "case")
	b, err := os.ReadFile(p) //nolint:gosec // in a folder of the test
	if err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string][]byte{"cut": b[:len(b)-1], "longer": append(bytes.Clone(b), 0), "changed": append(bytes.Clone(b[:len(b)-1]), b[len(b)-1]^1), "nothing": nil} {
		if err := os.WriteFile(p, x, 0o600); err != nil { //nolint:gosec // in a folder of the test
			t.Fatal(err)
		}
		if n, _, errw := call("-test-key", testKey, "-out", dir, p); n != 1 || errw == "" {
			t.Errorf("%s: opened", name)
		}
		if _, err := os.Lstat(dir); err == nil {
			t.Errorf("%s: something was written", name)
		}
	}
	if n, _, _ := call("-test-key", testKey, "-vault-key", "a/b", "-out", dir, p); n != 2 {
		t.Error("two keys were taken")
	}
	if n, _, _ := call("-out", dir, p); n != 2 {
		t.Error("no key was taken")
	}
}

// Vault does the unwrapping: the test plays its transit engine with the test key, whose id is test-v1.
func TestABundleIsOpenedWithVault(t *testing.T) {
	kb, err := os.ReadFile(testKey)
	if err != nil {
		t.Fatal(err)
	}
	unwrap, err := support.PrivateKey(kb)
	if err != nil {
		t.Fatal(err)
	}
	asked, status := 0, 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		var in struct {
			Ciphertext string `json:"ciphertext"`
		}
		if status != 200 || r.Header.Get("X-Vault-Token") != testToken || r.Method+" "+r.URL.Path != "POST /v1/osbc-transit/decrypt/test" || json.NewDecoder(r.Body).Decode(&in) != nil || !strings.HasPrefix(in.Ciphertext, "vault:v1:") {
			if status == 307 {
				w.Header().Set("Location", "https://192.0.2.1/")
			}
			w.WriteHeader(max(status, 403))
			_, _ = io.WriteString(w, "the secret answer")
			return
		}
		raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(in.Ciphertext, "vault:v1:"))
		k, err := unwrap(support.Header{KeyID: "test-v1", WrappedKey: raw})
		if err != nil {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(k)}})
	}))
	t.Cleanup(srv.Close)
	old := vaultClient.Transport
	vaultClient.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS12}}
	t.Cleanup(func() { vaultClient.Transport = old })
	t.Setenv("VAULT_ADDR", srv.URL)
	t.Setenv("VAULT_TOKEN", testToken)
	t.Setenv("VAULT_NAMESPACE", "")
	p := bundle(t, good...)
	dir := func() string { return filepath.Join(t.TempDir(), "case") }
	if n, _, errw := call("-vault-key", "osbc-transit/test", "-out", dir(), p); n != 0 || asked != 1 {
		t.Fatalf("%s, asked %d times", errw, asked)
	}
	if n, _, errw := call("-vault-key", "osbc-transit/osbc-support", "-out", dir(), p); n != 1 || !strings.Contains(errw, "test-v1") || asked != 1 {
		t.Errorf("another key: %s, asked %d times", errw, asked)
	}
	for _, s := range []int{403, 307, 500} {
		status = s
		if n, _, errw := call("-vault-key", "osbc-transit/test", "-out", dir(), p); n != 1 || strings.Contains(errw, "secret answer") || strings.Contains(errw, testToken) {
			t.Errorf("%d: %s", s, errw)
		}
	}
	for k, v := range map[string]string{"VAULT_ADDR": "http://vault.example.org", "VAULT_NAMESPACE": "x", "VAULT_TOKEN": ""} {
		t.Run(k, func(t *testing.T) {
			asked = 0
			t.Setenv(k, v)
			if n, _, errw := call("-vault-key", "osbc-transit/test", "-out", filepath.Join(t.TempDir(), "case"), p); n != 1 || !strings.Contains(errw, k) || asked != 0 {
				t.Error(errw)
			}
		})
	}
}
