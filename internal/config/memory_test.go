// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"slices"
	"testing"
)

func TestTheCheckLeavesTheServiceRoomToStart(t *testing.T) {
	// the check ends before the modules and the routes are set up, which takes memory too
	if CheckMemoryMB*4 > PrivateMemoryMB*3 {
		t.Errorf("a configuration that fills the %d MB of the check may not start with %d", CheckMemoryMB, PrivateMemoryMB)
	}
}

func TestAConfigurationThatIsOnlyTooLargeIsToldFromAWrongOne(t *testing.T) {
	refused := errors.New("exit status 1")
	says := errors.New("kamailio: exit status 255: CRITICAL: <core> [core/cfg.lex:1791]: addstr(): could not allocate private memory from pkg pool")
	for name, tc := range map[string]struct {
		needs int   // MB; 0 is a script that is wrong at any size
		with  error // what the check fails with
		want  error
		tried []int
	}{
		"fits":      {needs: CheckMemoryMB, with: refused, tried: []int{CheckMemoryMB}},
		"too large": {needs: CheckMemoryMB + 1, with: refused, want: ErrTooLarge, tried: []int{CheckMemoryMB, amplePrivateMemoryMB}},
		// far more than any check may use beside a service that has calls: Kamailio says it, and the check is not run again
		"far too large": {needs: 1 << 20, with: says, want: ErrTooLarge, tried: []int{CheckMemoryMB}},
		"wrong":         {with: refused, want: refused, tried: []int{CheckMemoryMB, amplePrivateMemoryMB}},
	} {
		var tried []int
		err := CheckWithMemory(func(mb int) error {
			tried = append(tried, mb)
			if tc.needs == 0 || mb < tc.needs {
				return tc.with
			}
			return nil
		})
		if !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) || !slices.Equal(tried, tc.tried) {
			t.Errorf("%s: %v after %v", name, err, tried)
		}
	}
}
