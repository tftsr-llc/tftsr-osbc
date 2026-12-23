// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestADiffOfEqualTextsIsEmptyAndOtherwiseShowsHunksWithContext(t *testing.T) {
	if d := unifiedDiff("a\nb\n", "a\nb\n"); d != "" {
		t.Errorf("%q", d)
	}
	var old, nw []string
	for i := 1; i <= 20; i++ {
		old = append(old, "line"+string(rune('a'+i)))
	}
	nw = append(nw, old...)
	nw[9] = "CHANGED"
	d := unifiedDiff(strings.Join(old, "\n")+"\n", strings.Join(nw, "\n")+"\n")
	if !strings.HasPrefix(d, "@@ -7,7 +7,7 @@\n") || !strings.Contains(d, "-linek\n+CHANGED\n") || strings.Count(d, "\n ") != 6 {
		t.Errorf("%s", d)
	}
}

func TestTwoFarApartChangesAreTwoHunks(t *testing.T) {
	var old []string
	for i := 0; i < 40; i++ {
		old = append(old, "l"+strings.Repeat("x", i))
	}
	nw := append([]string(nil), old...)
	nw[2], nw[35] = "first", "second"
	d := unifiedDiff(strings.Join(old, "\n")+"\n", strings.Join(nw, "\n")+"\n")
	if strings.Count(d, "@@ -") != 2 {
		t.Errorf("%s", d)
	}
}

func TestAnAdditionToNothingAndARemovalToNothing(t *testing.T) {
	if d := unifiedDiff("", "x\ny\n"); d != "@@ -0,0 +1,2 @@\n+x\n+y\n" {
		t.Errorf("%q", d)
	}
	if d := unifiedDiff("x\ny\n", ""); d != "@@ -1,2 +0,0 @@\n-x\n-y\n" {
		t.Errorf("%q", d)
	}
}

func TestAHugeComparisonFallsBackToWholeReplacement(t *testing.T) {
	a := strings.Repeat("a\n", 3000)
	b := strings.Repeat("b\n", 3000)
	d := unifiedDiff(a, b)
	if strings.Count(d, "\n-") < 2999 || strings.Count(d, "\n+") < 2999 {
		t.Errorf("%d bytes", len(d))
	}
}

// The page that reviews a change knows by this line that it puts the node into a pair (addsAPair in the GUI's lib.js).
func TestTheDiffOfANewPairHasTheLineTheReviewPageLooksFor(t *testing.T) {
	var c config.Config
	before := string(canonical(c))
	c.HA = &config.HA{NodeID: 1}
	if d := unifiedDiff(before, string(canonical(c))); !strings.Contains(d, "\n+  \"ha\": {\n") {
		t.Errorf("%s", d)
	}
}
