// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildPrintsTheDigestAndFetchNeedsCredentialsAndADigest(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := run([]string{"build", "-root", root, "-out", filepath.Join(t.TempDir(), "l")}, &out, &errb); rc != 0 || !strings.HasPrefix(out.String(), "sha256:") {
		t.Fatalf("build: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	t.Setenv("HARBOR_PULL_USER", "")
	t.Setenv("HARBOR_PULL_PASSWORD", "")
	errb.Reset()
	if rc := run([]string{"fetch", "-registry", "h", "-repo", "p/r", "-digest", "sha256:" + strings.Repeat("a", 64), "-dest", t.TempDir()}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "HARBOR_PULL_USER") {
		t.Fatalf("fetch without credentials: rc=%d err=%q", rc, errb.String())
	}
	t.Setenv("HARBOR_PULL_USER", "u")
	t.Setenv("HARBOR_PULL_PASSWORD", "p")
	errb.Reset()
	if rc := run([]string{"fetch", "-registry", "h", "-repo", "p/r", "-digest", "latest", "-dest", t.TempDir()}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "digest") {
		t.Fatalf("fetch by tag: rc=%d err=%q", rc, errb.String())
	}
	if rc := run([]string{"push"}, &out, &errb); rc != 2 {
		t.Fatalf("an unknown command returned %d", rc)
	}
}
