// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// keyConfig names one private key under /etc/osbc/tls; root is where the test's "/" is.
func keyConfig() config.Config {
	return config.Config{TLSContexts: []config.TLSContext{
		{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key"},
		{Name: "ca-only", CAFile: "/etc/osbc/tls/ca.pem"},
	}}
}

func putKey(t *testing.T, root string, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(root, "etc/osbc/tls")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "server.key")
	if err := os.WriteFile(p, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAPrivateKeyOnlyTheOwnerAndTheGroupCanReadIsAccepted(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o640, 0o400, 0o440} {
		root := t.TempDir()
		putKey(t, root, mode)
		if err := CheckKeyFiles(root, keyConfig()); err != nil {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
}

func TestAPrivateKeyOthersCanReachOrTheGroupCanWriteIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o604, 0o601, 0o660, 0o620, 0o666, 0o777} {
		root := t.TempDir()
		putKey(t, root, mode)
		err := CheckKeyFiles(root, keyConfig())
		if err == nil || !strings.Contains(err.Error(), "server.key") {
			t.Errorf("mode %o was accepted: %v", mode, err)
		}
	}
}

func TestAPrivateKeyThatIsASymlinkOrMissingOrNotAFileIsRefused(t *testing.T) {
	root := t.TempDir()
	real := putKey(t, root, 0o600)
	other := filepath.Join(root, "other.key")
	if err := os.Rename(real, other); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, real); err != nil {
		t.Fatal(err)
	}
	if err := CheckKeyFiles(root, keyConfig()); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("a symlink was accepted: %v", err)
	}
	if err := CheckKeyFiles(t.TempDir(), keyConfig()); err == nil {
		t.Error("a missing key was accepted")
	}
	root = t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/osbc/tls/server.key"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := CheckKeyFiles(root, keyConfig()); err == nil {
		t.Error("a directory was accepted as a key")
	}
}

func TestAPrivateKeyOwnedBySomeoneElseIsRefused(t *testing.T) {
	root := t.TempDir()
	putKey(t, root, 0o600)
	old := fileUID
	fileUID = func() int { return os.Geteuid() + 1 }
	defer func() { fileUID = old }()
	if err := CheckKeyFiles(root, keyConfig()); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Errorf("a key owned by another user was accepted: %v", err)
	}
}

func TestWithoutTLSContextsNothingIsChecked(t *testing.T) {
	if err := CheckKeyFiles(t.TempDir(), config.Config{}); err != nil {
		t.Error(err)
	}
}

// The directories on the way to the key matter as much as the key: whoever can write one can swap the key after the check.
func TestADirectoryOnTheWayThatOthersOrTheGroupCanWriteOrThatIsASymlinkIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o775, 0o777, 0o757} {
		root := t.TempDir()
		putKey(t, root, 0o600)
		if err := os.Chmod(filepath.Join(root, "etc/osbc/tls"), mode); err != nil { //nolint:gosec // the test needs a directory that is too open
			t.Fatal(err)
		}
		if err := CheckKeyFiles(root, keyConfig()); err == nil || !strings.Contains(err.Error(), "directory") {
			t.Errorf("directory mode %o was accepted: %v", mode, err)
		}
	}
	root := t.TempDir()
	putKey(t, root, 0o600)
	dir := filepath.Join(root, "etc/osbc/tls")
	moved := filepath.Join(root, "elsewhere")
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, dir); err != nil {
		t.Fatal(err)
	}
	if err := CheckKeyFiles(root, keyConfig()); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("a symlinked directory was accepted: %v", err)
	}
	root = t.TempDir()
	putKey(t, root, 0o600)
	if err := os.Chmod(filepath.Join(root, "etc/osbc"), 0o777); err != nil { //nolint:gosec // the test needs a directory that is too open
		t.Fatal(err)
	}
	if err := CheckKeyFiles(root, keyConfig()); err == nil {
		t.Error("a writable directory higher up was accepted")
	}
}

func TestAGroupReadableKeyOfAnotherGroupIsRefused(t *testing.T) {
	if os.Getegid() == 0 {
		t.Skip("running with group 0: the file's group is allowed")
	}
	root := t.TempDir()
	putKey(t, root, 0o640)
	old := allowedGIDs
	allowedGIDs = func() []int { return []int{0} }
	defer func() { allowedGIDs = old }()
	if err := CheckKeyFiles(root, keyConfig()); err == nil || !strings.Contains(err.Error(), "group") {
		t.Errorf("a key readable by another group was accepted: %v", err)
	}
	// 0600 is not group-readable: the group does not matter.
	putKey(t, root, 0o600)
	if err := CheckKeyFiles(root, keyConfig()); err != nil {
		t.Errorf("a 0600 key: %v", err)
	}
}
