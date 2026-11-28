// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/ghimport"
)

const repo = "tftsr-llc/tftsr-osbc"

type stub struct {
	verdict ghimport.Report
	result  ghimport.ImportResult
	err     error
	got     importConfig
}

func (s *stub) verify(context.Context, config, ghimport.Policy, int) ghimport.Report {
	return s.verdict
}
func (s *stub) doImport(_ context.Context, _ config, ic importConfig, _ ghimport.Policy) (ghimport.ImportResult, error) {
	s.got = ic
	return s.result, s.err
}

func loader(version, ledger string) func(context.Context, config) (string, ghimport.Ledger, string, error) {
	return func(context.Context, config) (string, ghimport.Ledger, string, error) {
		l, err := ghimport.ParseLedger(strings.NewReader(ledger))
		return version, l, strings.Repeat("b", 40), err
	}
}

func invoke(t *testing.T, s *stub, ld func(context.Context, config) (string, ghimport.Ledger, string, error), args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb, deps{verify: s.verify, load: ld, doImport: s.doImport})
	return code, out.String(), errb.String()
}

func TestVerifyExitCodesAndWhatTheOKPrints(t *testing.T) {
	ld := loader("1.0", "4242 newbie individual 1.0 2026-11-28 -\n")
	base := []string{"verify", "-repo", repo, "-pr", "7"}
	ok := ghimport.Report{OK: true, Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40), Commits: []string{"x"}, Files: []string{"internal/x.go"},
		Review: []string{"internal/x_test.go"}, CIRun: ghimport.Run{ID: 10, RunAttempt: 2}}
	code, out, _ := invoke(t, &stub{verdict: ok}, ld, base...)
	if code != 0 || !strings.Contains(out, "may be imported") || !strings.Contains(out, ok.Head) || !strings.Contains(out, ok.Base) ||
		!strings.Contains(out, "internal/x_test.go") || !strings.Contains(out, "run 10") || !strings.Contains(out, "Do NOT run them on this commit") {
		t.Errorf("ok: %d %q", code, out)
	}
	code, out, _ = invoke(t, &stub{verdict: ghimport.Report{Problems: []string{"ci job integration did not run"}}}, ld, base...)
	if code != 1 || !strings.Contains(out, "REFUSED") || !strings.Contains(out, "integration") || strings.Contains(out, "may be imported") {
		t.Errorf("refused: %d %q", code, out)
	}
	rep := ok
	rep.NewSignatory = &ghimport.LedgerEntry{ID: 9, Login: "x", Kind: "individual", Version: "1.0"}
	code, out, _ = invoke(t, &stub{verdict: rep}, ld, base...)
	if code != 0 || !strings.Contains(out, "9 x individual 1.0 ") || !strings.Contains(out, "https://github.com/"+repo+"/pull/7") {
		t.Errorf("a new signatory must be shown as a real, parseable ledger line: %d %q", code, out)
	}
	// ... and that line must parse.
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "9 x individual") {
			if _, err := ghimport.ParseLedger(strings.NewReader(strings.TrimSpace(l) + "\n")); err != nil {
				t.Errorf("the printed ledger line does not parse: %v", err)
			}
		}
	}
	rep.NewSignatory = &ghimport.LedgerEntry{ID: 4242, Login: "newbie", Kind: "individual", Version: "1.1"}
	if _, out, _ = invoke(t, &stub{verdict: rep}, loader("1.1", "4242 newbie individual 1.0 2026-11-28 -\n"), base...); !strings.Contains(out, "replace") {
		t.Errorf("an existing id at an older version must be REPLACED, not appended (a duplicate id breaks the ledger): %q", out)
	}
}

func TestArgumentAndLoadErrorsAreExit2(t *testing.T) {
	ok := &stub{verdict: ghimport.Report{OK: true}}
	ld := loader("1.0", "")
	for name, args := range map[string][]string{
		"no command":            {},
		"unknown command":       {"import"},
		"no repo":               {"verify", "-pr", "7"},
		"a bad repo":            {"verify", "-repo", "a;b", "-pr", "7"},
		"a repository not ours": {"verify", "-repo", "tftsr-IIc/tftsr-osbc", "-pr", "7"},
		"no pull request":       {"verify", "-repo", repo},
		"a negative number":     {"verify", "-repo", repo, "-pr", "-3"},
	} {
		if code, _, _ := invoke(t, ok, ld, args...); code != 2 {
			t.Errorf("%s: exit %d, want 2 (an unusable invocation is never a pass)", name, code)
		}
	}
	if code, _, _ := invoke(t, ok, loader("1.0", "this is not a ledger line\n"), "verify", "-repo", repo, "-pr", "7"); code != 2 {
		t.Errorf("a malformed ledger must be exit 2, got %d", code)
	}
	if code, _, _ := invoke(t, ok, loader("", ""), "verify", "-repo", repo, "-pr", "7"); code != 2 {
		t.Errorf("an empty CLA version must be exit 2, got %d", code)
	}
}

func TestTheReportNeverPrintsRawControlCharacters(t *testing.T) {
	_, out, _ := invoke(t, &stub{verdict: ghimport.Report{Problems: []string{"x \x1b[31m red ::error::y"}}}, loader("1.0", ""), "verify", "-repo", repo, "-pr", "7")
	if strings.Contains(out, "\x1b") || strings.Contains(out, "::error::") {
		t.Errorf("raw control text in the output: %q", out)
	}
}

func TestThePolicyGetsTheCommitTheLedgerWasReadFrom(t *testing.T) {
	var got ghimport.Policy
	d := deps{
		verify: func(_ context.Context, _ config, p ghimport.Policy, _ int) ghimport.Report {
			got = p
			return ghimport.Report{OK: true}
		},
		load: loader("1.0", ""),
	}
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"verify", "-repo", repo, "-pr", "7"}, &out, &errb, d); code != 0 {
		t.Fatalf("%d %s", code, errb.String())
	}
	if got.LedgerTip != strings.Repeat("b", 40) || got.Version != "1.0" {
		t.Errorf("the gate must compare the ledger's commit with the verified main: %+v", got)
	}
}

func TestImportArgumentsAreValidatedBeforeAnythingHappens(t *testing.T) {
	ld := loader("1.0", "")
	good := []string{"import", "-repo", repo, "-pr", "7", "-sha", strings.Repeat("a", 40), "-gitea-url", "https://gitea.example"}
	for name, mutate := range map[string]func([]string) []string{
		"no sha":              func(a []string) []string { return append(a[:5:5], a[7:]...) },
		"a short sha":         func(a []string) []string { b := append([]string{}, a...); b[6] = "abc"; return b },
		"a branch as the sha": func(a []string) []string { b := append([]string{}, a...); b[6] = "main"; return b },
		"plain http":          func(a []string) []string { b := append([]string{}, a...); b[8] = "http://gitea.example"; return b },
		"a bad staging name":  func(a []string) []string { return append(append([]string{}, a...), "-staging", "a;b") },
	} {
		s := &stub{}
		if code, _, _ := invoke(t, s, ld, mutate(good)...); code != 2 || s.got.sha != "" {
			t.Errorf("%s: exit %d (an unusable import is exit 2 and does nothing)", name, code)
		}
	}
}

func TestImportReportsWhereItLandedOrWhyItDidNot(t *testing.T) {
	ld := loader("1.0", "")
	args := []string{"import", "-repo", repo, "-pr", "7", "-sha", strings.Repeat("a", 40), "-gitea-url", "https://gitea.example"}
	s := &stub{result: ghimport.ImportResult{URL: "https://gitea.example/sarman/x/pulls/1", Branch: "gh-pr-7", Head: strings.Repeat("a", 40)}}
	code, out, _ := invoke(t, s, ld, args...)
	if code != 0 || !strings.Contains(out, "IMPORTED") || !strings.Contains(out, "/pulls/1") || s.got.sha != strings.Repeat("a", 40) || s.got.staging != "sarman/tftsr-osbc-import" {
		t.Errorf("%d %q %+v", code, out, s.got)
	}
	s = &stub{err: errors.New("the verified head is aaaa, not the confirmed bbbb \x1b[31m ::error::x")}
	code, out, _ = invoke(t, s, ld, args...)
	if code != 1 || !strings.Contains(out, "NOT IMPORTED") || strings.Contains(out, "\x1b") || strings.Contains(out, "::error::") {
		t.Errorf("%d %q", code, out)
	}
}

func TestVerifyDoesNotImport(t *testing.T) {
	s := &stub{verdict: ghimport.Report{OK: true}}
	invoke(t, s, loader("1.0", ""), "verify", "-repo", repo, "-pr", "7")
	if s.got.sha != "" {
		t.Error("verify must never call the import")
	}
}

func TestTheTokenComesFromAToolSpecificVariableOnly(t *testing.T) {
	t.Setenv("VAULT_ADDR", "")
	t.Setenv("GITEA_TOKEN", "the-owners-own-powerful-token")
	t.Setenv("GH_IMPORT_STAGING_TOKEN", "")
	if tok, err := giteaToken(context.Background()); err == nil || tok != "" {
		t.Errorf("a generic GITEA_TOKEN must not be used: %q %v", tok, err)
	}
	t.Setenv("GH_IMPORT_STAGING_TOKEN", "  the-bots-token \n")
	if tok, err := giteaToken(context.Background()); err != nil || tok != "the-bots-token" {
		t.Errorf("%q %v", tok, err)
	}
}
