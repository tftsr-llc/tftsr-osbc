// SPDX-License-Identifier: AGPL-3.0-only

package license

// SessionCap is the number of calls the entitlements allow at once: 0 for no bound, and the free tier's number for entitlements that name
// none.
func (e Entitlements) SessionCap() int {
	switch {
	case e.Unlimited || e.MaxSessions >= UnlimitedSessions:
		return 0
	case e.MaxSessions <= 0:
		return FreeSessions
	}
	return e.MaxSessions
}
