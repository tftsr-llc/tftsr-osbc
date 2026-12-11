// SPDX-License-Identifier: AGPL-3.0-only

package ocitool

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func build(t *testing.T, root string) (string, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "layout")
	d, err := Build(BuildOptions{Root: root, Out: out, Tag: "t"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return d, out
}

func sum(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

func TestTheSameContentGivesTheSameDigestWhateverTheFileTimes(t *testing.T) {
	files := map[string]string{"vendor/a/x.go": "package a", "vendor/modules.txt": "# m", "go.sum": "s", "go.mod": "m"}
	r1 := writeTree(t, files)
	r2 := writeTree(t, files)
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(r2, "go.sum"), old, old); err != nil {
		t.Fatal(err)
	}
	d1, _ := build(t, r1)
	d2, _ := build(t, r2)
	if d1 != d2 || !strings.HasPrefix(d1, "sha256:") {
		t.Fatalf("digests differ: %s %s", d1, d2)
	}
	files["go.sum"] = "other"
	if d3, _ := build(t, writeTree(t, files)); d3 == d1 {
		t.Fatal("different content gave the same digest")
	}
}

func TestBuildRefusesASymlink(t *testing.T) {
	root := writeTree(t, map[string]string{"a": "x"})
	if err := os.Symlink("a", filepath.Join(root, "l")); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(BuildOptions{Root: root, Out: filepath.Join(t.TempDir(), "o")}); err == nil {
		t.Fatal("a symlink went into the image")
	}
}

// fakeRegistry serves a layout directory as a registry that wants a bearer token for basic credentials.
func fakeRegistry(t *testing.T, layout string, manifests map[string][]byte) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/service/token" {
			if u, p, ok := r.BasicAuth(); !ok || u != "robot" || p != "pw" {
				http.Error(w, "no", http.StatusUnauthorized)
				return
			}
			_, _ = fmt.Fprint(w, `{"token":"tok"}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/service/token",service="harbor"`, srv.URL))
			http.Error(w, "auth", http.StatusUnauthorized)
			return
		}
		parts := strings.Split(r.URL.Path, "/")
		last := parts[len(parts)-1]
		if b, ok := manifests[last]; ok && strings.Contains(r.URL.Path, "/manifests/") {
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(b) //nolint:gosec // test server
			return
		}
		if strings.Contains(r.URL.Path, "/blobs/") {
			b, err := os.ReadFile(filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(last, "sha256:"))) //nolint:gosec // test path
			if err != nil {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b) //nolint:gosec // test server
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func manifestOf(t *testing.T, layout, digest string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:"))) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func registryFor(t *testing.T, srv *httptest.Server, user, pass string) Registry {
	u, _ := url.Parse(srv.URL)
	return Registry{Scheme: "http", Host: u.Host, User: user, Pass: pass}
}

func TestFetchUnpacksWhatBuildMade(t *testing.T) {
	root := writeTree(t, map[string]string{"vendor/a/x.go": "package a", "go.sum": "S"})
	d, layout := build(t, root)
	srv := fakeRegistry(t, layout, map[string][]byte{d: manifestOf(t, layout, d)})
	dest := t.TempDir()
	if err := registryFor(t, srv, "robot", "pw").Fetch(context.Background(), "tftsr/osbc-gomod", d, dest); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "vendor", "a", "x.go")) //nolint:gosec // test path
	if err != nil || string(got) != "package a" {
		t.Fatalf("file not unpacked: %v %q", err, got)
	}
}

func TestFetchRefusesBadCredentials(t *testing.T) {
	d, layout := build(t, writeTree(t, map[string]string{"a": "x"}))
	srv := fakeRegistry(t, layout, map[string][]byte{d: manifestOf(t, layout, d)})
	if err := registryFor(t, srv, "robot", "wrong").Fetch(context.Background(), "p/r", d, t.TempDir()); err == nil {
		t.Fatal("fetched with a wrong password")
	}
}

func TestFetchRefusesAManifestThatIsNotTheDigestAsked(t *testing.T) {
	d, layout := build(t, writeTree(t, map[string]string{"a": "x"}))
	d2, layout2 := build(t, writeTree(t, map[string]string{"a": "y"}))
	// the registry answers the digest d with the other image's manifest
	srv := fakeRegistry(t, layout, map[string][]byte{d: manifestOf(t, layout2, d2)})
	if err := registryFor(t, srv, "robot", "pw").Fetch(context.Background(), "p/r", d, t.TempDir()); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("a substituted manifest was accepted: %v", err)
	}
}

func TestFetchRefusesABlobThatIsNotItsDigest(t *testing.T) {
	d, layout := build(t, writeTree(t, map[string]string{"a": "x"}))
	// corrupt the layer blob in place
	entries, _ := os.ReadDir(filepath.Join(layout, "blobs", "sha256"))
	for _, e := range entries {
		p := filepath.Join(layout, "blobs", "sha256", e.Name())
		b, _ := os.ReadFile(p) //nolint:gosec // test path
		if bytes.HasPrefix(b, []byte("a")) && len(b) > 512 {
			b[0] = 'b'
			if err := os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // test path
				t.Fatal(err)
			}
		}
	}
	srv := fakeRegistry(t, layout, map[string][]byte{d: manifestOf(t, layout, d)})
	if err := registryFor(t, srv, "robot", "pw").Fetch(context.Background(), "p/r", d, t.TempDir()); err == nil {
		t.Fatal("a corrupted layer was unpacked")
	}
}

func TestFetchRefusesATokenRealmOnAnotherHost(t *testing.T) {
	d, layout := build(t, writeTree(t, map[string]string{"a": "x"}))
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("credentials were sent to another host")
	}))
	defer evil.Close()
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token"`, evil.URL))
		http.Error(w, "auth", http.StatusUnauthorized)
	}))
	defer reg.Close()
	_ = layout
	if err := registryFor(t, reg, "robot", "pw").Fetch(context.Background(), "p/r", d, t.TempDir()); err == nil {
		t.Fatal("followed a token realm on another host")
	}
}

func TestFetchRefusesAnythingButAFullDigest(t *testing.T) {
	for _, d := range []string{"latest", "sha256:abc", "", "sha256:" + strings.Repeat("g", 64)} {
		if err := (Registry{Scheme: "http", Host: "127.0.0.1:1"}).Fetch(context.Background(), "p/r", d, t.TempDir()); err == nil {
			t.Errorf("accepted %q", d)
		}
	}
}

// layerTar returns a tar with one raw entry, so that the unpacker's refusals can be tried.
func layerTar(t *testing.T, hdr tar.Header, body string, gz bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w interface {
		Write([]byte) (int, error)
		Close() error
	} = nopCloser{&buf}
	if gz {
		w = gzip.NewWriter(&buf)
	}
	tw := tar.NewWriter(w)
	hdr.Size = int64(len(body))
	if err := tw.WriteHeader(&hdr); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	_ = w.Close()
	return buf.Bytes()
}

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

// serveLayer serves an image made of one given layer and returns its manifest digest.
func serveLayer(t *testing.T, layer []byte, mediaType string) (*httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o750); err != nil {
		t.Fatal(err)
	}
	put := func(b []byte) string {
		d := sum(b)
		if err := os.WriteFile(filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(d, "sha256:")), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return d
	}
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	m := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[{"mediaType":"%s","digest":"%s","size":%d}]}`,
		put(cfg), len(cfg), mediaType, put(layer), len(layer))
	md := put([]byte(m))
	return fakeRegistry(t, dir, map[string][]byte{md: []byte(m)}), md
}

func TestFetchUnpacksAGzipLayerAndRefusesWhatEscapesTheDestination(t *testing.T) {
	good := layerTar(t, tar.Header{Name: "vendor/x", Typeflag: tar.TypeReg, Mode: 0o644}, "ok", true)
	srv, d := serveLayer(t, good, "application/vnd.oci.image.layer.v1.tar+gzip")
	dest := t.TempDir()
	if err := registryFor(t, srv, "robot", "pw").Fetch(context.Background(), "p/r", d, dest); err != nil {
		t.Fatalf("gzip layer: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "vendor", "x")); string(b) != "ok" { //nolint:gosec // test path
		t.Fatal("gzip layer not unpacked")
	}
	for name, h := range map[string]tar.Header{
		"dotdot":   {Name: "../evil", Typeflag: tar.TypeReg, Mode: 0o644},
		"absolute": {Name: "/etc/evil", Typeflag: tar.TypeReg, Mode: 0o644},
		"symlink":  {Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc", Mode: 0o777},
		"hardlink": {Name: "h", Typeflag: tar.TypeLink, Linkname: "vendor/x", Mode: 0o644},
		"whiteout": {Name: "vendor/.wh.x", Typeflag: tar.TypeReg, Mode: 0o644},
		"device":   {Name: "dev", Typeflag: tar.TypeChar, Mode: 0o644},
	} {
		srv, d := serveLayer(t, layerTar(t, h, "x", false), "application/vnd.oci.image.layer.v1.tar")
		dest := t.TempDir()
		if err := registryFor(t, srv, "robot", "pw").Fetch(context.Background(), "p/r", d, dest); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "evil")); err == nil {
			t.Errorf("%s: wrote outside the destination", name)
		}
	}
}

func TestFetchRefusesALayerLongerThanTheLimitWithoutKeepingIt(t *testing.T) {
	old := maxBlob
	maxBlob = 512
	defer func() { maxBlob = old }()
	big := layerTar(t, tar.Header{Name: "vendor/big", Typeflag: tar.TypeReg, Mode: 0o644}, strings.Repeat("x", 4096), false)
	srv, d := serveLayer(t, big, "application/vnd.oci.image.layer.v1.tar")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	dest := t.TempDir()
	if err := registryFor(t, srv, "robot", "pw").Fetch(context.Background(), "p/r", d, dest); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("a layer over the limit was accepted: %v", err)
	}
	if ents, _ := os.ReadDir(tmp); len(ents) != 0 {
		t.Errorf("the temporary copy of the blob was left behind: %d entries", len(ents))
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 0 {
		t.Error("something was unpacked")
	}
}
