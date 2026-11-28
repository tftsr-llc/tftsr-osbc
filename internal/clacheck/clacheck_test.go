// SPDX-License-Identifier: AGPL-3.0-only

package clacheck

import (
	"strings"
	"testing"
)

const accept = "I have read the CLA (individual, version 1.0) and I agree."

func signed(email string) string { return "fix a thing\n\nSigned-off-by: Some One <" + email + ">" }

func good() Input {
	return Input{
		Author:   "newbie",
		Version:  "1.0",
		Commits:  []Commit{{SHA: "aaaa111", AuthorEmail: "new@example.org", Message: signed("new@example.org"), Parents: 1}},
		Comments: []Comment{{Login: "newbie", Body: accept}},
	}
}

func problems(in Input) string { return strings.Join(Check(in).Problems, "\n") }

func TestAContributorWhoAcceptedAndSignedOffPasses(t *testing.T) {
	if r := Check(good()); !r.OK || len(r.Problems) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestAcceptanceInThePullRequestDescriptionCounts(t *testing.T) {
	in := good()
	in.Comments = nil
	in.Body = "Fixes a bug.\n\n" + accept + "\n"
	if r := Check(in); !r.OK {
		t.Fatalf("%+v", r)
	}
}

func TestNoAcceptanceFails(t *testing.T) {
	in := good()
	in.Comments = nil
	r := Check(in)
	if r.OK || !strings.Contains(problems(in), "CLA") {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(problems(in), accept) {
		t.Error("the message must say exactly what to write")
	}
}

func TestOnlyTheAuthorsOwnWordsCount(t *testing.T) {
	for name, c := range map[string]Comment{
		"another user":        {Login: "someone-else", Body: accept},
		"quoted reply":        {Login: "newbie", Body: "> " + accept},
		"inside a code block": {Login: "newbie", Body: "```\n" + accept + "\n```"},
		"in a sentence":       {Login: "newbie", Body: "I said: " + accept + " (not really)"},
		"negated":             {Login: "newbie", Body: "I do not agree. " + accept + "\n(just kidding)"},
		"html comment":        {Login: "newbie", Body: "<!--\n" + accept + "\n-->"},
		"indented code":       {Login: "newbie", Body: "    " + accept},
		"tab-indented code":   {Login: "newbie", Body: "\t" + accept},
		"trailing text":       {Login: "newbie", Body: accept + " Not really."},
	} {
		in := good()
		in.Comments = []Comment{c}
		if name == "negated" {
			in.Comments[0].Body = "I do not agree to the CLA"
		}
		if r := Check(in); r.OK {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheAcceptanceIsToleratedInCaseAndSpacing(t *testing.T) {
	for _, body := range []string{
		"i have read the cla (individual, version 1.0) and i agree",
		"  I have read the CLA (individual, version 1.0) and I agree.  ",
		"Thanks!\n\nI have read the CLA (individual, version 1.0) and I agree.\n\nCheers",
		"I have   read the CLA (individual,  version 1.0)  and I agree.",
	} {
		in := good()
		in.Comments = []Comment{{Login: "NewBie", Body: body}} // logins compare without case
		if r := Check(in); !r.OK {
			t.Errorf("%q refused: %v", body, r.Problems)
		}
	}
}

func TestAnOldVersionOfTheCLAIsNotEnough(t *testing.T) {
	in := good()
	in.Comments = []Comment{{Login: "newbie", Body: "I have read the CLA (individual, version 0.9) and I agree."}}
	r := Check(in)
	if r.OK || !strings.Contains(problems(in), "1.0") {
		t.Fatalf("%+v", r)
	}
}

func TestACorporateAcceptanceNeedsAnEntryInTheCorporateList(t *testing.T) {
	in := good()
	in.Comments = []Comment{{Login: "newbie", Body: "I have read the CLA (corporate, version 1.0) and I agree."}}
	if r := Check(in); r.OK {
		t.Fatal("a corporate acceptance by someone the corporate agreement does not list must fail")
	}
	in.Corporate = map[string]bool{"newbie": true}
	if r := Check(in); !r.OK {
		t.Fatalf("a designated person of a corporate contributor: %v", r.Problems)
	}
}

func TestSignatoriesAndTheExemptNeedNoComment(t *testing.T) {
	in := good()
	in.Comments = nil
	in.Signatories = map[string]string{"newbie": "1.0"}
	if r := Check(in); !r.OK {
		t.Fatalf("a recorded signatory: %v", r.Problems)
	}
	in.Signatories = map[string]string{"newbie": "0.9"}
	if r := Check(in); r.OK {
		t.Fatal("a signatory of an old version has to accept the new one")
	}
	in = good()
	in.Comments = nil
	in.Commits = []Commit{{SHA: "bbbb222", AuthorEmail: "x@example.org", Message: "no sign-off at all", Parents: 1}}
	in.Exempt = map[string]bool{"newbie": true}
	if r := Check(in); !r.OK {
		t.Fatalf("an exempt account (a maintainer) is not checked: %v", r.Problems)
	}
	in.Author, in.Exempt = "dependabot[bot]", nil
	if r := Check(in); r.OK {
		t.Fatal("an account name ending in [bot] must NOT be exempt by its name: only listed accounts are")
	}
	in.Exempt = map[string]bool{"dependabot[bot]": true}
	if r := Check(in); !r.OK {
		t.Fatalf("a listed bot account is exempt: %v", r.Problems)
	}
}

func TestEveryCommitMustBeSignedOffByItsAuthor(t *testing.T) {
	for name, msg := range map[string]string{
		"missing":        "just a message",
		"other address":  "msg\n\nSigned-off-by: Some One <other@example.org>",
		"no address":     "msg\n\nSigned-off-by: Some One",
		"in the middle":  "msg\n\nSigned-off-by: Some One <new@example.org>\n\nand more text after it",
		"wrong key":      "msg\n\nSigned-by: Some One <new@example.org>",
		"inline mention": "I will Signed-off-by: Some One <new@example.org> later",
	} {
		in := good()
		in.Commits = append(in.Commits, Commit{SHA: "cccc333", AuthorEmail: "new@example.org", Message: msg, Parents: 1})
		r := Check(in)
		if r.OK || !strings.Contains(problems(in), "cccc333") {
			t.Errorf("%s: %+v", name, r)
		}
	}
	in := good()
	in.Commits = []Commit{{SHA: "dddd444", AuthorEmail: "New@Example.ORG", Message: signed("new@example.org"), Parents: 1}}
	if r := Check(in); !r.OK {
		t.Errorf("addresses compare without case: %v", r.Problems)
	}
	in = good()
	in.Commits = append(in.Commits, Commit{SHA: "eeee555", AuthorEmail: "m@example.org", Message: "Merge branch 'main'", Parents: 2})
	if r := Check(in); r.OK {
		t.Error("a merge commit can carry any change (git commit-tree -p A -p B): it needs a sign-off like any other")
	}
	in.Commits[1].Message = "Merge branch 'main'\n\nSigned-off-by: M <m@example.org>"
	if r := Check(in); !r.OK {
		t.Errorf("a signed-off merge commit passes: %v", r.Problems)
	}
}

func TestTheTrailerBlockMayHaveSeveralTrailers(t *testing.T) {
	in := good()
	in.Commits = []Commit{{SHA: "ffff666", AuthorEmail: "new@example.org",
		Message: "subject\n\nbody\n\nCo-authored-by: Other <o@example.org>\nSigned-off-by: Some One <new@example.org>\nReviewed-by: X <x@example.org>\n", Parents: 1}}
	if r := Check(in); !r.OK {
		t.Fatalf("%v", r.Problems)
	}
}

func TestNoCommitsIsAProblemAndInputIsBounded(t *testing.T) {
	in := good()
	in.Commits = nil
	if r := Check(in); r.OK {
		t.Error("a pull request with no commits cannot be checked")
	}
	in = good()
	for i := 0; i < MaxCommits+1; i++ {
		in.Commits = append(in.Commits, in.Commits[0])
	}
	if r := Check(in); r.OK || !strings.Contains(problems(in), "commits") {
		t.Errorf("too many commits must fail closed: %+v", r)
	}
	in = good()
	in.Comments = []Comment{{Login: "newbie", Body: strings.Repeat("x", MaxBodyBytes+10) + "\n" + accept}}
	if r := Check(in); r.OK {
		t.Error("an acceptance hidden after a huge body must not count: bodies are cut at the limit")
	}
}

func TestParseList(t *testing.T) {
	m, err := ParseList(strings.NewReader("# comment\n\nalice 1.0 2026-11-28\nBob 1.0\n  carol   0.9  \n"))
	if err != nil || m["alice"] != "1.0" || m["bob"] != "1.0" || m["carol"] != "0.9" || len(m) != 3 {
		t.Fatalf("%v %v", m, err)
	}
	if _, err := ParseList(strings.NewReader("alice\n")); err == nil {
		t.Error("a line with no version must be refused")
	}
	if _, err := ParseList(strings.NewReader("alice 1.0\nALICE 1.1\n")); err == nil {
		t.Error("a duplicate must be refused")
	}
	if _, err := ParseList(strings.NewReader("bad name 1.0\n")); err == nil {
		t.Error("a login with a space must be refused")
	}
	if _, err := ParseList(strings.NewReader(strings.Repeat("a 1.0\n", MaxListLines+5))); err == nil {
		t.Error("an enormous list must be refused")
	}
}

func TestProblemsNeverCarryRawControlCharacters(t *testing.T) {
	in := good()
	in.Commits = []Commit{{SHA: "abc\n::error::x", AuthorEmail: "a@b\n::set-output name=x::y", Message: "no sign-off", Parents: 1}}
	for _, p := range Check(in).Problems {
		if strings.ContainsAny(p, "\n\r") {
			t.Errorf("a problem line contains a raw line break: %q", p)
		}
	}
}
