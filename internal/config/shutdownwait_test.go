// SPDX-License-Identifier: AGPL-3.0-only

package config

import "testing"

func TestTheShutdownWaitIsFifteenMinutesAndHasBounds(t *testing.T) {
	if got := (Timers{}).ShutdownWait(); got != 900 {
		t.Errorf("default %d", got)
	}
	for v, ok := range map[int]bool{0: true, 60: true, 3600: true, 59: false, 3601: false, -1: false} {
		if err := (Timers{ShutdownWaitSeconds: v}).validate(); (err == nil) != ok {
			t.Errorf("%d: %v", v, err)
		}
	}
}
