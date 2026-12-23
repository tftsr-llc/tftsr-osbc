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
	for name, tc := range map[string]struct {
		needs int // MB; 0 is a script that is wrong at any size
		want  error
		tried []int
	}{
		"fits":      {needs: CheckMemoryMB, tried: []int{CheckMemoryMB}},
		"too large": {needs: CheckMemoryMB + 1, want: ErrTooLarge, tried: []int{CheckMemoryMB, amplePrivateMemoryMB}},
		"wrong":     {want: refused, tried: []int{CheckMemoryMB, amplePrivateMemoryMB}},
	} {
		var tried []int
		err := CheckWithMemory(func(mb int) error {
			tried = append(tried, mb)
			if tc.needs == 0 || mb < tc.needs {
				return refused
			}
			return nil
		})
		if !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) || !slices.Equal(tried, tc.tried) {
			t.Errorf("%s: %v after %v", name, err, tried)
		}
	}
}
