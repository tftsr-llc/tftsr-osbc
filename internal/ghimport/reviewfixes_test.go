// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"errors"
	"strings"
	"testing"
)

// Tests for the findings of the review of the import step (F2, F5 and F6; the pusher and the API client have their own).

func TestTheTargetMustBeTheStagingRepositoryAndNotThePrimary(t *testing.T) {
	st, pu, g := setup()
	prm := params()
	prm.StagingRepo, prm.PrimaryRepo = "sarman/tftsr-osbc", "sarman/tftsr-osbc"
	if _, err := run(t, okReport(), st, pu, g, prm); err == nil || len(pu.calls) != 0 {
		t.Errorf("a staging repository equal to the primary must be refused before any write: %v %v", err, pu.calls)
	}
	prm.StagingRepo = "SARMAN/TFTSR-OSBC"
	if _, err := run(t, okReport(), st, pu, g, prm); err == nil {
		t.Error("the comparison must ignore case")
	}
	prm.StagingRepo, prm.PrimaryRepo = "", "sarman/tftsr-osbc"
	if _, err := run(t, okReport(), st, pu, g, prm); err == nil {
		t.Error("an empty staging repository was accepted")
	}
}

func TestTheStagingRepositoryIsCheckedBeforeAnyWrite(t *testing.T) {
	st, pu, g := setup()
	st.err["check"] = errors.New("the repository has Actions enabled")
	if _, err := run(t, okReport(), st, pu, g, params()); err == nil || len(pu.calls) != 0 || len(st.created) != 0 {
		t.Errorf("a staging repository that fails its check must stop everything: %v %v", err, pu.calls)
	}
}

func TestThePullRequestLinkIsBuiltFromTheRepositoryAndNumber(t *testing.T) {
	st, pu, g := setup()
	if _, err := run(t, okReport(), st, pu, g, params()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.created[0].Body, "https://github.com/tftsr-llc/tftsr-osbc/pull/7") {
		t.Errorf("the link must be built from the repository and number: %q", st.created[0].Body)
	}
	st2, pu2, g2 := setup()
	prm := params()
	prm.GitHubRepo = "not a repo"
	if _, err := run(t, okReport(), st2, pu2, g2, prm); err == nil {
		t.Error("an unusable GitHub repository name was accepted")
	}
}

func TestAFixedThreeBacktickFenceWouldBeClosedFromInside(t *testing.T) {
	st, pu, g := setup()
	rep := okReport()
	rep.Title = "x\n```\n@alice\n````\n@bob"
	if _, err := run(t, rep, st, pu, g, params()); err != nil {
		t.Fatal(err)
	}
	if !onlyInsideFences(st.created[0].Body, "@alice", "@bob") {
		t.Errorf("a title that tries to close the fence got out: %q", st.created[0].Body)
	}
}

func TestInvisibleAndReorderingCharactersAreDroppedFromTheFencedText(t *testing.T) {
	got := fenced("a\u200bb\u202ec\u2066d\ufeffe\u0085f\u2028g\x1bh\x7fi")
	for _, bad := range []string{"\u200b", "\u202e", "\u2066", "\ufeff", "\u0085", "\u2028", "\x1b", "\x7f"} {
		if strings.Contains(got, bad) {
			t.Errorf("%U survived: %q", []rune(bad)[0], got)
		}
	}
	if !strings.Contains(got, "abcdefghi") {
		t.Errorf("the visible text must be kept: %q", got)
	}
}

func TestTheFileListIsFencedAndCleaned(t *testing.T) {
	st, pu, g := setup()
	rep := okReport()
	rep.Files = []string{"internal/@alice.go", "internal/#12.go"}
	rep.Review = []string{"internal/x\x1b[31m_test.go"}
	if _, err := run(t, rep, st, pu, g, params()); err != nil {
		t.Fatal(err)
	}
	b := st.created[0].Body
	if !onlyInsideFences(b, "@alice", "#12") || strings.Contains(b, "\x1b") {
		t.Errorf("file names are untrusted text: %q", b)
	}
}

func TestATitleWithANewlineStaysOnOneLine(t *testing.T) {
	st, pu, g := setup()
	rep := okReport()
	rep.Title = "first\nsecond"
	if _, err := run(t, rep, st, pu, g, params()); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(st.created[0].Title, "\r\n") {
		t.Errorf("a pull request title is one line: %q", st.created[0].Title)
	}
}
