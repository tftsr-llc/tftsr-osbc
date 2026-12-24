// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func TestOneFileIsInstalledAloneAndOnlyWhenItChanged(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "etc/osbc-snmp/osbc.json")
	for i, c := range []struct {
		content string
		changed bool
	}{{"{}", true}, {"{}", false}, {`{"a":1}`, true}} {
		if got, err := InstallOne(root, render.SNMPConfigFile, c.content); err != nil || got != c.changed {
			t.Fatalf("%d: %v %v", i, got, err)
		}
		if b, err := os.ReadFile(dest); err != nil || string(b) != c.content { //nolint:gosec // below the test's own root
			t.Fatalf("%d: %q %v", i, b, err)
		}
	}
	if fi, err := os.Stat(dest); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("%v %v", fi, err)
	}
	if ents, err := os.ReadDir(filepath.Dir(dest)); err != nil || len(ents) != 1 {
		t.Errorf("something is left: %v %v", ents, err)
	}
	for _, name := range []string{"kamailio.cfg", "no-such-file"} { // a file that belongs with the others, and none
		if _, err := InstallOne(root, name, "x"); err == nil {
			t.Errorf("%s is installed alone", name)
		}
	}
	if _, err := InstallOne("", render.SNMPConfigFile, "x"); err == nil {
		t.Error("no root")
	}
}
