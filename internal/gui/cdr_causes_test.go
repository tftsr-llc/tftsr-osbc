// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
)

// The end causes and the directions the page lists are the service's: one list, the service's.
func TestThePageListsTheCausesAndDirectionsOfTheService(t *testing.T) {
	b, err := assets.ReadFile("assets/ui/lib.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	_, after, _ := strings.Cut(src, "export const CDR_CAUSES = [")
	list, _, _ := strings.Cut(after, "];")
	var got []string
	for _, m := range regexp.MustCompile(`\{ id: '([a-z_]+)'`).FindAllStringSubmatch(list, -1) {
		got = append(got, m[1])
	}
	want := cdr.Causes()
	if len(got) != len(want) {
		t.Fatalf("the page lists %v, the service gives %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("cause %d: the page has %q, the service %q", i, got[i], want[i])
		}
	}
	_, dirs, _ := strings.Cut(src, "const CDR_DIRECTIONS = {")
	dirs, _, _ = strings.Cut(dirs, "};")
	var gd []string
	for _, m := range regexp.MustCompile(`(?m)^\s+([a-z]+): '`).FindAllStringSubmatch(dirs, -1) {
		gd = append(gd, m[1])
	}
	wd := cdr.Directions()
	if len(gd) != len(wd) {
		t.Fatalf("the page has directions %v, the service %v", gd, wd)
	}
	for i := range wd {
		if gd[i] != wd[i] {
			t.Errorf("direction %d: %q, %q", i, gd[i], wd[i])
		}
	}
}
