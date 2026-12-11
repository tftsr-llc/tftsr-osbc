// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Prices are internal. The project is public, so no price list, no price figure and no link to a price list may be in the tree: the owner keeps them
// elsewhere. (What is already in the published history is a matter for the mirror plan: docs/PUBLIC-MIRROR.md, gate 9.) The figures themselves are NOT
// listed here: a canary list would publish them again.

var (
	// a currency symbol and an amount that is written as an amount: with thousands separators, cents or a k/m suffix (a shell $1 or an awk $10 never is)
	anAmount = regexp.MustCompile(`(?:US\$|\$|€|£)\s?(?:\d{1,3}(?:,\d{3})+|\d+\.\d{2}\b|\d+\s?[kKmM]\b)`)
	// a currency in words next to a number
	aCurrencyWord = regexp.MustCompile(`(?i)\b\d[\d,.]*\s?(?:USD|EUR|GBP|CAD|dollars?|euros?)\b|\b(?:USD|EUR|GBP|CAD)\s?\d`)
	// in prose: a dollar sign and a number ($6 per session), once code spans and code blocks are taken out
	aProseAmount = regexp.MustCompile(`\$\s?\d+\b`)
	codeFence    = regexp.MustCompile("(?s)```.*?```")
	codeSpan     = regexp.MustCompile("`[^`\n]*`")
	// a file name, or a link to one, that names prices
	aPriceName = regexp.MustCompile(`(?i)pric[a-z-]*\.(?:md|txt|html|csv|tsv|xlsx?|pdf)`)
)

// files that talk about the price list on purpose (the mirror plan names the file that has to leave the history, this test and the ticket explain the rule)
var mayNameThePriceList = map[string]bool{
	"docs/PUBLIC-MIRROR.md":                                    true,
	"internal/hygiene/pricing_test.go":                         true,
	"docs/tickets/TICKET_SUMMARY_2026-12-01-remove-pricing.md": true,
	"internal/ghimport/ghimport.go":                            true, // the deny list
	"internal/ghimport/verify_test.go":                         true,
}

func TestThePriceListIsNotInThePublicRepository(t *testing.T) {
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || n == "vendor" || n == "out" || n == "kamailio-run" || strings.HasPrefix(n, "kamailio-run-") {
				return filepath.SkipDir
			}
			return nil
		}
		if rel != "internal/hygiene/pricing_test.go" && rel != "docs/tickets/TICKET_SUMMARY_2026-12-01-remove-pricing.md" && aPriceName.MatchString(filepath.Base(rel)) {
			t.Errorf("%s: a file that names prices is in the repository: pricing is internal", rel)
		}
		b, err := os.ReadFile(path) //nolint:gosec // files of this repository
		if err != nil {
			return err
		}
		if strings.ContainsRune(string(b), 0) || rel == "LICENSE" || strings.HasPrefix(rel, "packaging/licenses/") || rel == "go.sum" || strings.HasPrefix(rel, "docs/bom/") {
			return nil
		}
		text := string(b)
		for _, m := range anAmount.FindAllString(text, 3) {
			t.Errorf("%s has a price figure (%s): pricing is internal", rel, m)
		}
		if m := aCurrencyWord.FindString(text); m != "" && rel != "internal/hygiene/pricing_test.go" {
			t.Errorf("%s has an amount in a currency (%s): pricing is internal", rel, m)
		}
		if strings.HasSuffix(rel, ".md") || strings.HasSuffix(rel, ".txt") || strings.HasSuffix(rel, ".html") {
			prose := codeSpan.ReplaceAllString(codeFence.ReplaceAllString(text, ""), "")
			for _, m := range aProseAmount.FindAllString(prose, 3) {
				t.Errorf("%s has a dollar amount in its text (%s): pricing is internal", rel, m)
			}
		}
		if !mayNameThePriceList[rel] && aPriceName.MatchString(text) {
			t.Errorf("%s refers to a price list (%s), which is not in the repository", rel, aPriceName.FindString(text))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// What the patterns catch, and what they let through (a shell variable, an awk field, a plain number).
func TestThePricePatternsCatchPricesAndNotShellVariables(t *testing.T) {
	d := "$" // the samples are built, so that this file has no amount in it
	for _, s := range []string{d + "7,777 a year", "US" + d + " 7,777", d + "1.23", d + "3k", "€" + " 7,777", "£" + "7,777", "7777 USD", "USD 77", "7 dollars", "7,777 EUR"} {
		if !anAmount.MatchString(s) && !aCurrencyWord.MatchString(s) {
			t.Errorf("%q is not caught", s)
		}
	}
	if !aProseAmount.MatchString("it costs " + d + "6 per session") {
		t.Error("a small dollar rate in prose is not caught")
	}
	for _, s := range []string{"echo $1", "awk '{print $10}'", "${HOME}", "$PATH", "version 1.2.3", "port 5060", "15 minutes", "a $var(x) in a script"} {
		if anAmount.MatchString(s) || aCurrencyWord.MatchString(s) {
			t.Errorf("%q is a false positive", s)
		}
	}
	for _, n := range []string{"PRICING.md", "pricing.md", "Prices.md", "price-list.csv", "docs/pricing-research.md"} {
		if !aPriceName.MatchString(n) {
			t.Errorf("%q is not caught as a name", n)
		}
	}
	if aPriceName.MatchString("priority.md") || aPriceName.MatchString("description.md") {
		t.Error("a false positive on a name")
	}
}

// The mirror plan says what has to be done about the price list in the published history, and that it is not done.
func TestThePublicMirrorPlanSaysThePriceListIsInThePublishedHistory(t *testing.T) {
	plan := read(t, "docs/PUBLIC-MIRROR.md")
	row := regexp.MustCompile(`(?m)^\| 9 \| \*\*The price list is in the published history\*\*.*$`).FindString(plan)
	if row == "" {
		t.Fatal("docs/PUBLIC-MIRROR.md has no gate 9 about the price list in the published history")
	}
	if !strings.Contains(row, "**open**") && !strings.Contains(row, "| done") {
		t.Errorf("gate 9 has no status: %s", row)
	}
	if strings.Count(plan, "\n| 9 |") != 1 {
		t.Error("two gates are numbered 9")
	}
}
