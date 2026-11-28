// SPDX-License-Identifier: AGPL-3.0-only

// Package clacheck decides whether a pull request may be merged as far as the contributor paperwork goes: its
// author has accepted the Contributor License Agreement (or is a recorded signatory, or is exempt) and every
// commit carries a Signed-off-by line of its author (the Developer Certificate of Origin).
//
// It is pure: the command in cmd/cla-check fetches the data from the Gitea or GitHub API and prints the result.
// Everything it reads comes from the pull request and is untrusted, so the input is bounded and only the author's own
// words count.
package clacheck

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Limits on untrusted input.
const (
	MaxCommits   = 500
	MaxBodyBytes = 64 << 10
	MaxListLines = 5000
)

// Commit is one commit of the pull request.
type Commit struct {
	SHA         string
	AuthorEmail string
	Message     string
	Parents     int
}

// Comment is a comment on the pull request.
type Comment struct {
	Login string
	Body  string
}

// Input is everything Check needs.
type Input struct {
	Author   string // login of the pull request's author
	Body     string // the pull request description
	Commits  []Commit
	Comments []Comment
	// Version is the current CLA version, for example "1.0".
	Version string
	// Signatories maps a login to the CLA version it accepted (cla/signatories.txt).
	Signatories map[string]string
	// Corporate lists the logins designated by a corporate CLA (cla/corporate.txt).
	Corporate map[string]bool
	// Exempt lists the accounts that need neither the CLA nor the sign-off check (the owner and listed bots; cla/<platform>/exempt.txt).
	// A bot is exempt only when listed: its name ending in [bot] means nothing.
	Exempt map[string]bool
}

// Result is the verdict and what to fix.
type Result struct {
	OK       bool
	Problems []string
}

var (
	acceptRe  = regexp.MustCompile(`(?i)^i have read the cla \((individual|corporate),\s*version\s+([0-9]+\.[0-9]+)\)\s+and i agree\.?$`)
	trailerRe = regexp.MustCompile(`^[A-Za-z][A-Za-z-]*:\s*\S`)
	signedRe  = regexp.MustCompile(`(?i)^signed-off-by:\s*.+<([^<>\s]+)>\s*$`)
	spaces    = regexp.MustCompile(`\s+`)
	// (?s): a comment may span lines.
	htmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)
)

// Check applies the rules.
func Check(in Input) Result {
	var problems []string
	if len(in.Commits) == 0 {
		problems = append(problems, "the pull request has no commits to check")
	}
	if len(in.Commits) > MaxCommits {
		problems = append(problems, fmt.Sprintf("the pull request has more than %d commits; split it", MaxCommits))
		return Result{Problems: problems}
	}
	if exempt(in) {
		return Result{OK: len(problems) == 0, Problems: problems}
	}
	if p := claProblem(in); p != "" {
		problems = append(problems, p)
	}
	for _, c := range in.Commits {
		// Merge commits too: `git commit-tree -p A -p B` makes a "merge" that carries any change at all.
		if !signedOff(c) {
			problems = append(problems, fmt.Sprintf("commit %s has no \"Signed-off-by: Name <address>\" line in its last paragraph matching its author address %q: "+
				"add it with `git commit --amend -s` (or `git rebase --signoff main` for several commits; merge commits need `git merge --signoff`) and push again",
				safe(short(c.SHA)), safe(c.AuthorEmail)))
		}
	}
	return Result{OK: len(problems) == 0, Problems: problems}
}

func exempt(in Input) bool {
	// Only listed accounts: a blanket "name ends in [bot]" rule would exempt every installed app on GitHub.
	for k, v := range in.Exempt {
		if v && strings.EqualFold(k, in.Author) {
			return true
		}
	}
	return false
}

func claProblem(in Input) string {
	author := strings.ToLower(in.Author)
	if v, ok := lookup(in.Signatories, author); ok && v == in.Version {
		return ""
	}
	corp := false
	for k, v := range in.Corporate {
		if v && strings.EqualFold(k, in.Author) {
			corp = true
		}
	}
	tryBody := func(body string) (kind, version string, ok bool) {
		for _, l := range lines(body) {
			if m := acceptRe.FindStringSubmatch(l); m != nil {
				return strings.ToLower(m[1]), m[2], true
			}
		}
		return "", "", false
	}
	var found []string
	consider := func(body string) bool {
		kind, ver, ok := tryBody(body)
		if !ok {
			return false
		}
		if ver != in.Version {
			found = append(found, fmt.Sprintf("you accepted version %s, the current version is %s", ver, in.Version))
			return false
		}
		if kind == "corporate" && !corp {
			found = append(found, "a corporate acceptance counts only for a person named in the corporate agreement's schedule (cla/corporate.txt)")
			return false
		}
		return true
	}
	if consider(in.Body) {
		return ""
	}
	for _, c := range in.Comments {
		if strings.EqualFold(c.Login, in.Author) && consider(c.Body) {
			return ""
		}
	}
	msg := fmt.Sprintf("the author (%s) has not accepted the Contributor License Agreement (CLA.md). "+
		"Comment on the pull request, on a line of its own: \"I have read the CLA (individual, version %s) and I agree.\"", safe(in.Author), in.Version)
	if len(found) > 0 {
		msg += " (" + strings.Join(found, "; ") + ")"
	}
	return msg
}

func lookup(m map[string]string, login string) (string, bool) {
	for k, v := range m {
		if strings.EqualFold(k, login) {
			return v, true
		}
	}
	return "", false
}

// lines returns the lines of body that could be an acceptance: the body is cut at MaxBodyBytes, fenced code blocks and
// quoted lines are dropped, and each line is trimmed and its white space collapsed.
func lines(body string) []string {
	if len(body) > MaxBodyBytes {
		body = body[:MaxBodyBytes]
	}
	// What the reader cannot see must not count: HTML comments and indented code blocks.
	body = htmlComment.ReplaceAllString(strings.ReplaceAll(body, "\r\n", "\n"), "")
	var out []string
	fenced := false
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, "    ") || strings.HasPrefix(l, "\t") {
			continue
		}
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			fenced = !fenced
			continue
		}
		if fenced || strings.HasPrefix(t, ">") {
			continue
		}
		out = append(out, spaces.ReplaceAllString(t, " "))
	}
	return out
}

// signedOff reports whether the commit message has a subject, a blank line, and a last paragraph made only of trailers
// (Key: value lines) that includes a Signed-off-by line for the commit's author address.
func signedOff(c Commit) bool {
	msg := strings.TrimRight(strings.ReplaceAll(c.Message, "\r\n", "\n"), " \t\n")
	i := strings.LastIndex(msg, "\n\n")
	if i < 0 {
		return false // no separate trailer paragraph: the subject alone is not a trailer block
	}
	found := false
	for _, l := range strings.Split(msg[i+2:], "\n") {
		l = strings.TrimSpace(l)
		if !trailerRe.MatchString(l) {
			return false // prose in the trailer paragraph
		}
		if m := signedRe.FindStringSubmatch(l); m != nil && strings.EqualFold(m[1], c.AuthorEmail) {
			found = true
		}
	}
	return found
}

// safe makes untrusted text printable on one line (it ends up in CI logs, where a line break or "::" could fake a command).
func safe(s string) string {
	q := fmt.Sprintf("%q", s)
	return strings.ReplaceAll(q[1:len(q)-1], "::", ":\\:")
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// ParseList reads a list file: one login and a version per line (an optional date may follow), blank lines and lines
// starting with # ignored. Logins compare without case; a duplicate or a malformed line is an error.
func ParseList(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	n := 0
	for sc.Scan() {
		n++
		if n > MaxListLines {
			return nil, fmt.Errorf("more than %d lines", MaxListLines)
		}
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 2 {
			return nil, fmt.Errorf("line %d: want \"login version [date]\"", n)
		}
		login := strings.ToLower(f[0])
		if !loginRe.MatchString(login) {
			return nil, fmt.Errorf("line %d: %q is not an account name", n, f[0])
		}
		if !versionRe.MatchString(f[1]) {
			return nil, fmt.Errorf("line %d: %q is not a version like 1.0", n, f[1])
		}
		if _, dup := out[login]; dup {
			return nil, fmt.Errorf("line %d: %s appears twice", n, f[0])
		}
		out[login] = f[1]
	}
	return out, sc.Err()
}

var (
	loginRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._\[\]-]{0,63}$`)
	versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
)
