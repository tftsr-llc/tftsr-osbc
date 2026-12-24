// SPDX-License-Identifier: AGPL-3.0-only

package testimage

import (
	"fmt"
	"testing"
)

// judged is a test that only notes how it would end.
type judged struct {
	testing.TB
	how string
}

func (j *judged) Helper() {}
func (j *judged) Fatalf(format string, a ...any) {
	j.how = "failed: " + fmt.Sprintf(format, a...)
	panic(j)
}
func (j *judged) Skipf(format string, a ...any) {
	j.how = "skipped: " + fmt.Sprintf(format, a...)
	panic(j)
}

func TestAnImageThatWasNamedAndIsMissingIsAFailure(t *testing.T) {
	for name, want := range map[string]string{"": "skipped: no x", "osbc-sbc:other": "failed: no x"} {
		t.Setenv(env, name)
		j := &judged{TB: t}
		func() {
			defer func() { _ = recover() }()
			Missing(j, "no %s", "x")
		}()
		if j.how != want {
			t.Errorf("with %q: %q", name, j.how)
		}
	}
	t.Setenv(env, "")
	if SBC() != "osbc-sbc:dev" {
		t.Error(SBC())
	}
	t.Setenv(env, "osbc-sbc:other")
	if SBC() != "osbc-sbc:other" {
		t.Error("the variable is not read when the test runs")
	}
}
