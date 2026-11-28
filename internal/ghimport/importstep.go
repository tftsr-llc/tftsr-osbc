// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Staging is the staging repository in the primary Gitea: no runner, no secrets, no mirror.
type Staging interface {
	// Check refuses unless the repository really is a staging repository: private, Actions off, and this identity cannot administer it.
	Check(ctx context.Context) error
	BranchSHA(ctx context.Context, branch string) (sha string, ok bool, err error)
	FindOpenPull(ctx context.Context, head string) (number int, ok bool, err error)
	CreatePull(ctx context.Context, title, body, head, base string) (url string, err error)
	UpdatePull(ctx context.Context, n int, title, body string) (url string, err error)
}

// Pusher pushes refs to the staging repository. lease, when not empty, is "refs/heads/NAME:OLDSHA" for --force-with-lease.
type Pusher interface {
	Push(ctx context.Context, lease string, refspecs ...string) error
}

// ImportParams says what to import.
type ImportParams struct {
	PR  int
	SHA string // the commit the owner saw verified and confirms: anything else is refused
	// StagingBranchPrefix is "gh-pr-": the imported commit goes to the branch gh-pr-<PR>.
	StagingBranchPrefix string
	// StagingRepo is the staging repository (owner/name) and PrimaryRepo the primary one: they must differ, or a contributor's commit would
	// be pushed into the repository whose runner and secrets it must never reach.
	StagingRepo, PrimaryRepo string
	// GitHubRepo is the public repository; the link to the pull request is built from it and the number, never taken from GitHub's answer.
	GitHubRepo string
}

// ImportResult is where the import landed.
type ImportResult struct {
	URL    string
	Branch string
	Head   string
}

var prefixRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,20}$`)

// Import re-verifies the pull request, then pushes exactly the verified commit to the staging repository and opens (or updates)
// the pull request there for the owner's review. Everything that can refuse is checked and read BEFORE the first write.
func Import(ctx context.Context, verify func(context.Context) Report, git Git, st Staging, push Pusher, prm ImportParams) (ImportResult, error) {
	if prm.PR <= 0 {
		return ImportResult{}, errors.New("not a pull request number")
	}
	if !prefixRe.MatchString(prm.StagingBranchPrefix) {
		return ImportResult{}, fmt.Errorf("unusable staging branch prefix %q", prm.StagingBranchPrefix)
	}
	if !shaRe.MatchString(prm.SHA) {
		return ImportResult{}, errors.New("-sha must be the full commit id that `verify` printed")
	}
	if !repoRe.MatchString(prm.StagingRepo) || !repoRe.MatchString(prm.PrimaryRepo) || strings.EqualFold(prm.StagingRepo, prm.PrimaryRepo) {
		return ImportResult{}, errors.New("the staging repository must be a repository of its own, different from the primary repository")
	}
	if !repoRe.MatchString(prm.GitHubRepo) {
		return ImportResult{}, fmt.Errorf("%q is not the GitHub repository's owner/name", prm.GitHubRepo)
	}
	rep := verify(ctx)
	if !rep.OK {
		return ImportResult{}, fmt.Errorf("the pull request may not be imported: %s", strings.Join(rep.Problems, "; "))
	}
	if !strings.EqualFold(rep.Head, prm.SHA) {
		return ImportResult{}, fmt.Errorf("the verified head is %s, not the confirmed %s: the pull request changed, look at it again", short(rep.Head), short(prm.SHA))
	}
	head, base := strings.ToLower(rep.Head), strings.ToLower(rep.Base)
	branch := fmt.Sprintf("%s%d", prm.StagingBranchPrefix, prm.PR)

	// Reads first.
	if err := st.Check(ctx); err != nil {
		return ImportResult{}, fmt.Errorf("the staging repository is not safe to write to: %w", err)
	}
	stagingMain, mainExists, err := st.BranchSHA(ctx, "main")
	if err != nil {
		return ImportResult{}, fmt.Errorf("reading the staging repository: %w", err)
	}
	syncMain := !mainExists || !strings.EqualFold(stagingMain, base)
	if syncMain && mainExists {
		ok, err := git.IsAncestor(ctx, stagingMain, base)
		if err != nil {
			return ImportResult{}, fmt.Errorf("cannot compare the staging main with main: %w", err)
		}
		if !ok {
			return ImportResult{}, errors.New("the staging repository's main is not an ancestor of main: it has diverged, and the tool never forces it")
		}
	}
	oldBranch, branchExists, err := st.BranchSHA(ctx, branch)
	if err != nil {
		return ImportResult{}, fmt.Errorf("reading the staging repository: %w", err)
	}
	pullNumber, pullExists, err := st.FindOpenPull(ctx, branch)
	if err != nil {
		return ImportResult{}, fmt.Errorf("reading the staging repository: %w", err)
	}
	title, body := composePull(rep, prm.PR, fmt.Sprintf("https://github.com/%s/pull/%d", prm.GitHubRepo, prm.PR))

	// Writes.
	if syncMain {
		if err := push.Push(ctx, "", base+":refs/heads/main"); err != nil {
			return ImportResult{}, fmt.Errorf("bringing the staging main up to date: %w", err)
		}
	}
	src := fmt.Sprintf("refs/gh-import/%d/%s", prm.PR, head)
	if branchExists {
		// A branch from an earlier import is replaced only if it still holds what this tool last saw.
		err = push.Push(ctx, fmt.Sprintf("refs/heads/%s:%s", branch, oldBranch), fmt.Sprintf("%s:refs/heads/%s", src, branch))
	} else {
		err = push.Push(ctx, "", fmt.Sprintf("%s:refs/heads/%s", src, branch))
	}
	if err != nil {
		return ImportResult{}, fmt.Errorf("pushing the verified commit: %w", err)
	}
	var url string
	if pullExists {
		url, err = st.UpdatePull(ctx, pullNumber, title, body)
	} else {
		url, err = st.CreatePull(ctx, title, body, branch, "main")
	}
	if err != nil {
		return ImportResult{}, fmt.Errorf("the commit is pushed to %s but the pull request could not be written: %w", branch, err)
	}
	return ImportResult{URL: url, Branch: branch, Head: head}, nil
}

// cleanTitle reduces untrusted text to letters, digits, spaces and a few quiet symbols: it cannot mention a person, reference an
// issue, form a link or an image, or carry markup or control characters.
func cleanTitle(s string) string {
	var b strings.Builder
	last := ' '
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == ' ', r == ',', r == ':', r == '_', r == '-':
		default:
			r = '?'
		}
		if r == '?' && last == '?' {
			continue
		}
		b.WriteRune(r)
		last = r
	}
	out := strings.TrimSpace(b.String())
	if rs := []rune(out); len(rs) > 80 {
		out = string(rs[:80])
	}
	return out
}

// fenced puts untrusted text in a code block whose fence is longer than any run of backticks in it, so nothing inside is interpreted.
func fenced(text string) string {
	longest, run := 0, 0
	for _, r := range text {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", max(3, longest+1))
	var clean strings.Builder
	for _, r := range text {
		switch {
		case r == '\n':
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f): // C0 and C1 controls
			continue
		case r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r): // line separators; zero-width, bidi and other invisible format characters
			continue
		}
		clean.WriteRune(r)
	}
	return fence + "\n" + clean.String() + "\n" + fence
}

func composePull(rep Report, n int, prURL string) (string, string) {
	title := fmt.Sprintf("GitHub PR %d: %s", n, cleanTitle(rep.Title))
	author := rep.AuthorLogin
	if !loginRe.MatchString(author) {
		author = "(unusual login)"
	}
	var b strings.Builder
	b.WriteString("Imported from GitHub by `gh-import`. Review the diff here; nothing in this repository runs workflows.\n\n")
	fmt.Fprintf(&b, "GitHub pull request: %s\n\n", prURL)
	fmt.Fprintf(&b, "- Verified head: `%s` (the only commit this tool imports)\n- Base (`main`): `%s`\n- GitHub ci: run %d, attempt %d, every job succeeded\n- Commits: %d\n\n",
		rep.Head, rep.Base, rep.CIRun.ID, rep.CIRun.RunAttempt, len(rep.Commits))
	b.WriteString("Contributor (GitHub login) and the pull request's title, exactly as written there, shown inert:\n\n")
	b.WriteString(fenced(author + "\n" + strings.NewReplacer("\r", " ", "\n", " ").Replace(rep.Title)))
	b.WriteString("\n\nChanged files (read the first group before anything else: test code and fixtures run on the internal runner after the import):\n\n")
	review := map[string]bool{}
	var list []string
	for _, f := range rep.Review {
		review[f] = true
		list = append(list, "READ FIRST  "+f)
	}
	for _, f := range rep.Files {
		if !review[f] {
			list = append(list, "            "+f)
		}
	}
	b.WriteString(fenced(strings.Join(list, "\n")))
	if e := rep.NewSignatory; e != nil {
		if line, err := FormatLedgerLine(*e, time.Now().UTC().Format("2006-01-02"), prURL); err == nil {
			b.WriteString("\n\nNew signatory: when this is merged, record them in `cla/github/ledger.txt` (replace the line for the id if it exists) (the date shown is today's; use the merge date):\n\n")
			b.WriteString(fenced(line))
		}
	}
	return title, b.String()
}
