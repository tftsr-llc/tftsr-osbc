// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"strings"
	"testing"
)

// What a person reads before they accept a forced upgrade says at least this (docs/UPGRADE.md, "Forced upgrade").
func TestTheRisksOfAForcedUpgradeSayWhatCanHappen(t *testing.T) {
	text := ForceRisks()
	for _, want := range []string{"cannot be known", "911", "right now", "Restarting the media relay cuts whatever audio it carries", "does not complete", "check that the SBC and its audio work", "end the calls that are left", "ENDED", ForcePhrase} {
		if !strings.Contains(text, want) {
			t.Errorf("the risks do not say %q:\n%s", want, text)
		}
	}
	for _, l := range strings.Split(text, "\n") {
		if len(l) > 160 {
			t.Errorf("a line that a terminal or the status of the web upgrade cuts: %q", l)
		}
	}
}
