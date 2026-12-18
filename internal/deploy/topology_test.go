// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// The key of the topology masking is read by Kamailio's group and nobody else, is installed beside the script that includes it, and goes when the feature does.
func TestTheTopologyKeyIsReadableByKamailiosGroupOnly(t *testing.T) {
	var asked []string
	old, oldRoot, oldHas := setGroup, groupRoot, hasGroup
	t.Cleanup(func() { setGroup, groupRoot, hasGroup = old, oldRoot, oldHas })
	setGroup = func(_ *os.File, group string) error { asked = append(asked, group); return nil }
	hasGroup = func(os.FileInfo, string) bool { return true }
	root := t.TempDir()
	groupRoot = root
	f := files()
	f[render.TopologyKeyFile] = "modparam(\"topoh\", \"mask_key\", \"k\")\n"
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "kamailio" {
		t.Errorf("groups set: %v", asked)
	}
	fi, err := os.Stat(filepath.Join(root, "etc/kamailio", render.TopologyKeyFile))
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("the key file: %v %v", fi, err)
	}
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "etc/kamailio", render.TopologyKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("the key file is left when the feature is off")
	}
}
