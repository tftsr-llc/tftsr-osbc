// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// The logging service's configuration and the copies of its TLS and signing files are read by its group alone, and go when i3 logging does.
func TestTheLoggingServicesFilesAreReadableByItsGroupOnly(t *testing.T) {
	var asked []string
	old, oldRoot, oldHas := setGroup, groupRoot, hasGroup
	t.Cleanup(func() { setGroup, groupRoot, hasGroup = old, oldRoot, oldHas })
	setGroup = func(_ *os.File, group string) error { asked = append(asked, group); return nil }
	hasGroup = func(os.FileInfo, string) bool { return true }
	root := t.TempDir()
	groupRoot = root
	f := files()
	names := map[string]string{render.I3ConfigFile: "osbc.json", render.I3CAFile: "i3-ca.pem", render.I3CertificateFile: "i3-client.crt",
		render.I3PrivateKeyFile: "i3-client.key", render.I3SigningKeyFile: "i3-signing.key", render.I3SigningCertFile: "i3-signing.crt"}
	for n := range names {
		f[n] = n + "\n"
	}
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if len(asked) != len(names) || slices.ContainsFunc(asked, func(g string) bool { return g != "osbc-i3log" }) {
		t.Errorf("groups set: %v", asked)
	}
	for n, p := range names {
		fi, err := os.Stat(filepath.Join(root, "etc/osbc-i3log", p))
		if err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", n, fi, err)
		}
	}
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	for _, p := range names {
		if _, err := os.Lstat(filepath.Join(root, "etc/osbc-i3log", p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is left", p)
		}
	}
}

// The recording service's copies of its TLS files are read by its group alone.
func TestTheRecordingServicesTLSFilesAreReadableByItsGroupOnly(t *testing.T) {
	var asked []string
	old, oldRoot, oldHas := setGroup, groupRoot, hasGroup
	t.Cleanup(func() { setGroup, groupRoot, hasGroup = old, oldRoot, oldHas })
	setGroup = func(_ *os.File, group string) error { asked = append(asked, group); return nil }
	hasGroup = func(os.FileInfo, string) bool { return true }
	root := t.TempDir()
	groupRoot = root
	f := files()
	names := []string{render.SIPRECConfigFile, render.SIPRECCAFile, render.SIPRECCertFile, render.SIPRECKeyFile}
	for _, n := range names {
		f[n] = n + "\n"
	}
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if len(asked) != len(names) || slices.ContainsFunc(asked, func(g string) bool { return g != "osbc-siprec" }) {
		t.Errorf("groups set: %v", asked)
	}
	for _, p := range []string{"osbc.json", render.SIPRECCAFile, render.SIPRECCertFile, render.SIPRECKeyFile} {
		if fi, err := os.Stat(filepath.Join(root, "etc/osbc-siprec", p)); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
}
