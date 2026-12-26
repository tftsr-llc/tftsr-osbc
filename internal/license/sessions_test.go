// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"testing"
	"time"
)

// An evaluation license (the trial) is a hard limit of the free tier's number of calls, whatever its file says (owner decision, 2026-12-24).
func TestAnEvaluationHoldsAtMostTheFreeTiersCallsWhateverItsFileSays(t *testing.T) {
	pub, priv := keys(t)
	now := time.Now().Truncate(time.Second)
	host := "0123456789abcdef0123456789abcdef"
	v1, err := Sign(priv, Entitlements{Version: 1, ID: "t", Edition: EditionEvaluation, HostID: host, MaxSessions: 6000,
		Features: []Feature{FeatureCore, FeatureNENA}, IssuedAt: now.Add(-time.Hour), Expires: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	exp := now.Add(time.Hour)
	v2 := signV2(t, priv, EntitlementsV2{Version: 2, ID: "t", Edition: EditionEvaluation, HostID: host, Features: []Feature{FeatureCore, FeatureNENA},
		IssuedAt: now.Add(-time.Hour), Expires: &exp, Limits: Limits{Sessions: Count(6000)}})
	for name, blob := range map[string]string{"v1": v1, "v2": v2} {
		for _, tc := range []struct {
			at    time.Time
			state State
		}{{now, StateActive}, {now.Add(2 * time.Hour), StateExpired}} {
			st, err := Evaluate(pub, blob, host, tc.at)
			if err != nil || st.State != tc.state {
				t.Fatalf("%s: %v %v", name, st.State, err)
			}
			if e := st.Entitlements; e.SessionCap() != FreeSessions || e.MaxSessions != FreeSessions || e.Unlimited || e.EmergencyOverCap() {
				t.Errorf("%s %s: %+v", name, tc.state, e)
			}
			if got := PublishedOf(st, tc.at).MaxSessions; got != FreeSessions {
				t.Errorf("%s %s: published %d", name, tc.state, got)
			}
		}
	}
	// and whoever builds the entitlements without Evaluate
	for _, e := range []Entitlements{{Edition: EditionEvaluation, MaxSessions: 6000}, {Edition: EditionEvaluation, Unlimited: true, MaxSessions: UnlimitedSessions}} {
		if e.SessionCap() != FreeSessions {
			t.Errorf("%+v: %d", e, e.SessionCap())
		}
	}
}

// A 911 call goes over the number of calls only under a paid license (owner decision, 2026-12-24); the free tier, the trial and lab licenses do not.
func TestOnlyAPaidLicenseLetsA911CallOverItsNumber(t *testing.T) {
	for edition, want := range map[string]bool{
		EditionBusiness: true, EditionPSAP: true, EditionEnterprise: true,
		EditionEvaluation: false, EditionLab: false, "community": false, "": false,
	} {
		if got := (Entitlements{Edition: edition}).EmergencyOverCap(); got != want {
			t.Errorf("%q: %v", edition, got)
		}
	}
	if Free().EmergencyOverCap() {
		t.Error("the free tier")
	}
}
