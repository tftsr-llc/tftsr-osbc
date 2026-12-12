// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func captureCfg(files ...string) config.Config {
	c := config.Config{Capture: &config.Capture{}}
	for i, f := range files {
		c.Capture.Feeds = append(c.Capture.Feeds, config.CaptureFeed{Name: string(rune('a' + i)), AuthKeyFile: f})
	}
	return c
}

func TestCaptureKeysAreReadFromTheirFilesAndLeftOutWhenTheyCannotBe(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "osbc-capture")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ok.secret", "s3cret-Key\n")
	write("big.secret", strings.Repeat("x", 1<<20))
	if err := os.Symlink(filepath.Join(dir, "ok.secret"), filepath.Join(dir, "link.secret")); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	keys := captureKeys(root, captureCfg("/etc/osbc-capture/ok.secret", "/etc/osbc-capture/missing.secret", "/etc/osbc-capture/big.secret", "/etc/osbc-capture/link.secret", ""), &log)
	if keys["/etc/osbc-capture/ok.secret"] != "s3cret-Key" {
		t.Errorf("the key is %q: the newline is to be cut", keys["/etc/osbc-capture/ok.secret"])
	}
	for _, left := range []string{"missing", "big", "link"} {
		if _, ok := keys["/etc/osbc-capture/"+left+".secret"]; ok {
			t.Errorf("%s is read though it cannot be (missing, too large, or a link)", left)
		}
	}
	if len(keys) != 1 {
		t.Errorf("%d keys: %v", len(keys), keys)
	}
	if strings.Contains(log.String(), "s3cret-Key") || !strings.Contains(log.String(), "cannot be read") {
		t.Errorf("the log must name the failure and never a password: %q", log.String())
	}
}

func TestCaptureKeysWithoutACaptureSectionIsNil(t *testing.T) {
	if captureKeys(t.TempDir(), config.Config{}, &bytes.Buffer{}) != nil {
		t.Error("no capture section, no keys")
	}
}
