// SPDX-License-Identifier: AGPL-3.0-only

package license

import "testing"

// 0 is no bound; entitlements that say no number are not "no bound".
func TestTheNumberOfCallsALicenseAllows(t *testing.T) {
	for want, e := range map[int]Entitlements{
		6000:         {MaxSessions: 6000},
		0:            {Unlimited: true, MaxSessions: UnlimitedSessions},
		FreeSessions: {},
	} {
		if got := e.SessionCap(); got != want {
			t.Errorf("%+v: %d, want %d", e, got, want)
		}
	}
	if got := (Entitlements{MaxSessions: UnlimitedSessions}).SessionCap(); got != 0 {
		t.Errorf("the unlimited number: %d", got)
	}
}
