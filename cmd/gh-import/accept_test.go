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

type acceptStub struct {
	acceptErr, rejectErr error
	result               ghimport.AcceptResult
	gotAccept            importConfig
	gotReject            rejectConfig
	loaded               bool
}

func (a *acceptStub) deps() deps {
	return deps{
		verify: func(context.Context, config, ghimport.Policy, int) ghimport.Report { return ghimport.Report{OK: true} },
		load: func(context.Context, config) (string, ghimport.Ledger, string, error) {
			a.loaded = true
			return "1.0", ghimport.Ledger{}, strings.Repeat("b", 40), nil
		},
		doAccept: func(_ context.Context, _ config, ic importConfig, _ ghimport.Policy) (ghimport.AcceptResult, error) {
			a.gotAccept = ic
			return a.result, a.acceptErr
		},
		doReject: func(_ context.Context, _ config, rc rejectConfig, _ ghimport.Policy) error {
			a.gotReject = rc
			return a.rejectErr
		},
	}
}

func call(t *testing.T, d deps, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb, d)
	return code, out.String() + errb.String()
}

func TestAcceptNeedsTheSameConfirmationsAsImport(t *testing.T) {
	good := []string{"accept", "-repo", repo, "-pr", "7", "-sha", strings.Repeat("a", 40), "-gitea-url", "https://gitea.example"}
	for name, mutate := range map[string]func([]string) []string{
		"no sha":     func(a []string) []string { return append(a[:5:5], a[7:]...) },
		"short sha":  func(a []string) []string { b := append([]string{}, a...); b[6] = "abc"; return b },
		"plain http": func(a []string) []string { b := append([]string{}, a...); b[8] = "http://gitea.example"; return b },
	} {
		s := &acceptStub{}
		if code, _ := call(t, s.deps(), mutate(good)...); code != 2 || s.gotAccept.sha != "" {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}

func TestAcceptReportsTheOutcome(t *testing.T) {
	args := []string{"accept", "-repo", repo, "-pr", "7", "-sha", strings.Repeat("a", 40), "-gitea-url", "https://gitea.example"}
	s := &acceptStub{result: ghimport.AcceptResult{Head: strings.Repeat("a", 40), RecordPull: "https://gitea.example/sarman/x/pulls/21"}}
	code, out := call(t, s.deps(), args...)
	if code != 0 || !strings.Contains(out, "ACCEPTED") || !strings.Contains(out, "/pulls/21") || s.gotAccept.sha != strings.Repeat("a", 40) {
		t.Errorf("%d %q", code, out)
	}
	s = &acceptStub{acceptErr: errors.New("the commit is in the primary's main, but these steps failed: x \x1b[31m ::error::y"), result: ghimport.AcceptResult{Head: strings.Repeat("a", 40)}}
	code, out = call(t, s.deps(), args...)
	if code != 1 || !strings.Contains(out, "NOT FULLY ACCEPTED") || strings.Contains(out, "\x1b") || strings.Contains(out, "::error::") {
		t.Errorf("a partial failure is exit 1 and says so, with the text made safe: %d %q", code, out)
	}
}

func TestRejectNeedsAReasonAndDoesNotNeedTheLedger(t *testing.T) {
	s := &acceptStub{}
	if code, _ := call(t, s.deps(), "reject", "-repo", repo, "-pr", "7", "-gitea-url", "https://gitea.example"); code != 2 {
		t.Errorf("a rejection without a reason is a usage error: %d", code)
	}
	code, out := call(t, s.deps(), "reject", "-repo", repo, "-pr", "7", "-gitea-url", "https://gitea.example", "-reason", "This duplicates #12.")
	if code != 0 || !strings.Contains(out, "REJECTED") || s.gotReject.reason != "This duplicates #12." || s.loaded {
		t.Errorf("%d %q loaded=%v", code, out, s.loaded)
	}
	s = &acceptStub{rejectErr: errors.New("the GitHub pull request is not open")}
	if code, out := call(t, s.deps(), "reject", "-repo", repo, "-pr", "7", "-gitea-url", "https://gitea.example", "-reason", "x"); code != 1 || !strings.Contains(out, "NOT REJECTED") {
		t.Errorf("%d %q", code, out)
	}
}
