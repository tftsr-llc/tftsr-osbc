// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"os"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// The web page shows the same risks and asks for the same phrase as the console and the command.
func TestThePageHasTheRisksAndThePhraseOfAForcedUpgrade(t *testing.T) {
	b, err := os.ReadFile("assets/ui/lib.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range append([]string{upgrade.ForcePhrase}, upgrade.ForceRiskLines...) {
		if !strings.Contains(string(b), "'"+want+"'") {
			t.Errorf("lib.js lacks %q", want)
		}
	}
}
