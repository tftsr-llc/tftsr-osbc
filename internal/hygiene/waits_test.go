// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"path/filepath"
	"regexp"
	"testing"
)

// The tests of the services run with the race detector on a shared runner, where a service has taken more than 15 seconds to start
// and the test gave up a moment before it did. A limit on such a wait only matters when something is broken, so it is generous: the
// waits and request timeouts of these tests are named (patience), never a number of seconds.
func TestTheWaitsOfTheServiceTestsAreGenerous(t *testing.T) {
	short := regexp.MustCompile(`(time\.Now\(\)\.Add\(|Timeout: +|time\.After\()[0-9]+ \* time\.Second`)
	for _, dir := range []string{"cmd/osbc-api", "cmd/osbc-apply", "cmd/osbc-console", "internal/console/host", "internal/console/nettool"} {
		files, err := filepath.Glob(filepath.Join("..", "..", dir, "*_test.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no test files (%v)", dir, err)
		}
		for _, f := range files {
			rel, err := filepath.Rel(filepath.Join("..", ".."), f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range short.FindAllString(read(t, rel), -1) {
				t.Errorf("%s: %s", rel, m)
			}
		}
	}
}
