// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"strings"
	"testing"
)

// The unit tests run with the race detector on a shared runner, where a package can take more than Go's default of ten minutes and the
// job more than a quarter of an hour: a limit that cuts a healthy run off makes the checks red for no fault of the change.
func TestTheUnitTestsHaveTimeToFinishInCI(t *testing.T) {
	if mk := read(t, "Makefile"); !strings.Contains(mk, "\tgo test -race -count=1 -timeout 25m $(TEST_FLAGS) ./...\n") {
		t.Error("make test does not give a package 25 minutes")
	}
	for _, f := range []string{".gitea/workflows/ci.yml", ".github/workflows/ci.yml"} {
		if !strings.Contains(read(t, f), "\n    timeout-minutes: 60\n") {
			t.Errorf("%s does not give the unit job 60 minutes", f)
		}
	}
}

// Several tests hold the code to a wall-clock limit (a hostile input is refused in bounded time). On the runner, which is several
// times slower than a developer's machine, packages that run side by side compete for the processor and healthy code misses the
// limit: CI tests one package at a time.
func TestCITestsOnePackageAtATime(t *testing.T) {
	for _, f := range []string{".gitea/workflows/ci.yml", ".github/workflows/ci.yml"} {
		if !strings.Contains(read(t, f), "make test TEST_FLAGS=-p=1") {
			t.Errorf("%s does not test one package at a time", f)
		}
	}
}
