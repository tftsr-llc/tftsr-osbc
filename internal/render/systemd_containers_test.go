// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A test that boots systemd in a privileged container must keep it from applying the image's sysctl settings: some are the whole Docker host's
// (kernel.core_pattern among them), and stay changed after the container is gone. The next test that needs a core file then gets none.
func TestSystemdTestContainersLeaveTheHostsKernelSettingsAlone(t *testing.T) {
	const boot, mask = `"/sbin/` + `init"`, `"/dev/null:/etc/systemd/system/systemd-sysctl.service"`
	found := 0
	for _, pattern := range []string{"../../cmd/*/*_test.go", "../../internal/*/*_test.go"} {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f) //nolint:gosec // the repository's own tests
			if err != nil {
				t.Fatal(err)
			}
			boots := strings.Count(string(b), boot)
			found += boots
			if masked := strings.Count(string(b), mask); masked < boots {
				t.Errorf("%s boots systemd %d times and masks systemd-sysctl %d times", f, boots, masked)
			}
		}
	}
	if found == 0 {
		t.Fatal("no test boots systemd: update this test")
	}
}
