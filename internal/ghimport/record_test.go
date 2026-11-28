// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readRepoFile(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join("..", "..", name)) //nolint:gosec // our own repository file
}

const ledgerFile = "# a comment\n# another\n"

func TestUpdateLedgerAppendsANewSignatory(t *testing.T) {
	e := LedgerEntry{ID: 4242, Login: "newbie", Kind: "individual", Version: "1.0"}
	out, err := UpdateLedger(ledgerFile, e, "2026-11-28", "https://github.com/o/r/pull/7")
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseLedger(strings.NewReader(out))
	if err != nil || l[4242] != e {
		t.Fatalf("the result must parse and hold the entry: %v %v\n%s", l, err, out)
	}
	if !strings.HasPrefix(out, ledgerFile) || !strings.HasSuffix(out, "\n") || strings.Count(out, "4242") != 1 {
		t.Errorf("comments are kept and the file ends with one newline: %q", out)
	}
}

func TestUpdateLedgerReplacesAnExistingIDInsteadOfDuplicatingIt(t *testing.T) {
	text := ledgerFile + "4242 newbie individual 1.0 2026-01-01 -\n77 other individual 1.0 2026-02-02 -\n"
	e := LedgerEntry{ID: 4242, Login: "renamed", Kind: "individual", Version: "1.1"}
	out, err := UpdateLedger(text, e, "2026-11-28", "https://github.com/o/r/pull/9")
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseLedger(strings.NewReader(out))
	if err != nil {
		t.Fatalf("a duplicate id would break the ledger: %v\n%s", err, out)
	}
	if l[4242].Version != "1.1" || l[4242].Login != "renamed" || l[77].Login != "other" || len(l) != 2 {
		t.Errorf("%v", l)
	}
	if strings.Index(out, "77 other") < strings.Index(out, "4242 renamed") {
		t.Errorf("the replaced line stays where it was: %q", out)
	}
}

func TestUpdateLedgerRefusesBadInput(t *testing.T) {
	e := LedgerEntry{ID: 1, Login: "a", Kind: "individual", Version: "1.0"}
	if _, err := UpdateLedger("not a ledger\n", e, "2026-11-28", "-"); err == nil {
		t.Error("a ledger that does not parse must not be edited")
	}
	bad := e
	bad.Login = "a b"
	if _, err := UpdateLedger(ledgerFile, bad, "2026-11-28", "-"); err == nil {
		t.Error("an invalid entry was accepted")
	}
}

const contributorsFile = "# Contributors\n\n## Contributors\n\nintro text\n\n<!-- contributors:begin -->\n*No outside contributors yet.*\n<!-- contributors:end -->\n\n## Acknowledgements\n"

func TestUpdateContributorsAddsAHandleOnceAndKeepsTheRest(t *testing.T) {
	out, err := UpdateContributors(contributorsFile, "newbie", "2026-11")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "- [@newbie](https://github.com/newbie): first contribution 2026-11") || strings.Contains(out, "No outside contributors yet") {
		t.Errorf("%s", out)
	}
	if !strings.Contains(out, "## Acknowledgements") || !strings.Contains(out, "intro text") {
		t.Errorf("the rest of the file must be kept: %s", out)
	}
	again, err := UpdateContributors(out, "NewBie", "2026-12")
	if err != nil || again != out {
		t.Errorf("a handle already listed (case-insensitively) is not added again: %v\n%s", err, again)
	}
	second, err := UpdateContributors(out, "friend", "2026-12")
	if err != nil || !strings.Contains(second, "[@friend]") || strings.Index(second, "@newbie") > strings.Index(second, "@friend") {
		t.Errorf("entries stay in the order they first contributed: %v\n%s", err, second)
	}
}

func TestUpdateContributorsRefusesWhatCouldBreakTheFile(t *testing.T) {
	for _, login := range []string{"", "a b", "x]\n- evil", "a/b", "x[bot]", "-lead"} {
		if _, err := UpdateContributors(contributorsFile, login, "2026-11"); err == nil {
			t.Errorf("login %q was accepted", login)
		}
	}
	if _, err := UpdateContributors("# no markers here\n", "newbie", "2026-11"); err == nil {
		t.Error("a file without the markers must not be guessed at")
	}
	if _, err := UpdateContributors(contributorsFile, "newbie", "11/2026"); err == nil {
		t.Error("a malformed month was accepted")
	}
	dup := contributorsFile + "<!-- contributors:begin -->\n"
	if _, err := UpdateContributors(dup, "newbie", "2026-11"); err == nil {
		t.Error("a file with the marker twice is ambiguous")
	}
}

func TestTheRealContributorsFileCarriesTheMarkers(t *testing.T) {
	b, err := readRepoFile("CONTRIBUTORS.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateContributors(string(b), "some-contributor", "2026-11"); err != nil {
		t.Errorf("CONTRIBUTORS.md must keep the markers the import tool needs: %v", err)
	}
}
