// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"strings"
	"testing"
)

// The unit tests run with the race detector on a shared runner, where a package can take more than Go's default of ten minutes and the
// job more than a quarter of an hour: a limit that cuts a healthy run off makes the checks red for no fault of the change.
func TestTheUnitTestsHaveTimeToFinishInCI(t *testing.T) {
	if mk := read(t, "Makefile"); !strings.Contains(mk, "\tgo test -race -count=1 -timeout 25m ./...\n") {
		t.Error("make test does not give a package 25 minutes")
	}
	for _, f := range []string{".gitea/workflows/ci.yml", ".github/workflows/ci.yml"} {
		if !strings.Contains(read(t, f), "\n    timeout-minutes: 40\n") {
			t.Errorf("%s does not give the unit job 40 minutes", f)
		}
	}
}
