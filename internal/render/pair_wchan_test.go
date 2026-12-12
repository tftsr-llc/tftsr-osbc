// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import "testing"

func TestSleepsInASelectNamesTheTimerWaitsOfBothKernelsAndNotALock(t *testing.T) {
	for wchan, want := range map[string]bool{
		"do_select\ndo_select\n":               true,
		"poll_schedule_timeout.constprop.0\n":  true,
		"futex_wait_queue\nfutex_wait_queue\n": false,
		"do_semtimedop\n":                      false,
		"":                                     false,
	} {
		if got := sleepsInASelect(wchan); got != want {
			t.Errorf("sleepsInASelect(%q) = %v, want %v", wchan, got, want)
		}
	}
}
