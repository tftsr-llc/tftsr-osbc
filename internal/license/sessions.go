// SPDX-License-Identifier: AGPL-3.0-only

package license

// SessionCap is the number of calls the entitlements allow at once: 0 for no bound, and the free tier's number for entitlements that name
// none. An evaluation (the trial) never has more than the free tier's number (owner decision, 2026-12-24).
func (e Entitlements) SessionCap() int {
	switch {
	case isEvaluation(e):
		return FreeSessions
	case e.Unlimited || e.MaxSessions >= UnlimitedSessions:
		return 0
	case e.MaxSessions <= 0:
		return FreeSessions
	}
	return e.MaxSessions
}

// EmergencyOverCap says whether a 911 call is let in over the number of calls: under a paid license (its grace period included), never in the free
// tier, a trial or a lab license (owner decision, 2026-12-24).
func (e Entitlements) EmergencyOverCap() bool {
	switch e.Edition {
	case EditionBusiness, EditionPSAP, EditionEnterprise:
		return true
	}
	return false
}
