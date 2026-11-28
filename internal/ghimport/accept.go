// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// StagingAcceptor is the staging repository as accept and reject use it: everything import needs, and closing the pull request.
type StagingAcceptor interface {
	Staging
	ClosePull(ctx context.Context, n int) error
}

// PullState is what accept needs to know about the GitHub pull request right now.
type PullState struct {
	SHA         string
	Open        bool
	AuthorLogin string
}

// GitHubWriter reads the pull request's state and closes it with a comment: the owner's own gh login, the only write the tool makes on GitHub.
type GitHubWriter interface {
	PullState(ctx context.Context, n int) (PullState, error)
	CloseWithComment(ctx context.Context, n int, comment string) error
}

// Primary is the primary repository, with the owner's own git login.
type Primary interface {
	// Contains reports whether the commit is already part of the primary's main.
	Contains(ctx context.Context, sha string) (bool, error)
	// ReadFile reads a file as it is in a commit.
	ReadFile(ctx context.Context, commit, path string) (string, error)
	// Push fast-forwards the primary's main to the commit (a plain push: it fails if main is not an ancestor of it).
	Push(ctx context.Context, sha string) error
	// RecordBranch makes a commit on top of base that replaces the given files, and pushes it as a new branch.
	RecordBranch(ctx context.Context, base, branch string, files map[string]string, message string) error
	// CreatePull opens a pull request from the branch into main and returns its address.
	CreatePull(ctx context.Context, head, title, body string) (string, error)
}

// AcceptParams says what to accept.
type AcceptParams struct {
	PR                  int
	SHA                 string // the commit the owner confirms: verified, staged, and the head of the GitHub pull request
	StagingBranchPrefix string
	GitHubRepo          string
	Now                 time.Time
}

// AcceptResult is what happened.
type AcceptResult struct {
	Head       string
	RecordPull string
}

const (
	ledgerPath       = "cla/github/ledger.txt"
	contributorsPath = "CONTRIBUTORS.md"
)

// Accept merges the verified, staged commit into the primary repository and tells the contributor. Everything that can refuse is
// checked before the push (which cannot be undone); after it, every remaining step is tried and what failed is reported, and running
// accept again finishes the closing steps (it recognises a commit that is already in main and does not push again).
func Accept(ctx context.Context, verify func(context.Context) Report, st StagingAcceptor, pr Primary, gh GitHubWriter, prm AcceptParams) (AcceptResult, error) {
	if prm.PR <= 0 || !shaRe.MatchString(prm.SHA) || !prefixRe.MatchString(prm.StagingBranchPrefix) || !repoRe.MatchString(prm.GitHubRepo) {
		return AcceptResult{}, errors.New("accept needs a pull request number, the full verified commit id, and the repositories")
	}
	sha := strings.ToLower(prm.SHA)
	branch := fmt.Sprintf("%s%d", prm.StagingBranchPrefix, prm.PR)
	prURL := fmt.Sprintf("https://github.com/%s/pull/%d", prm.GitHubRepo, prm.PR)

	// Reads and refusals.
	merged, err := pr.Contains(ctx, sha)
	if err != nil {
		return AcceptResult{}, fmt.Errorf("cannot tell whether the commit is already in main: %w", err)
	}
	state, err := gh.PullState(ctx, prm.PR)
	if err != nil {
		return AcceptResult{}, fmt.Errorf("cannot read the GitHub pull request: %w", err)
	}
	if !state.Open || !strings.EqualFold(state.SHA, sha) {
		return AcceptResult{}, fmt.Errorf("the GitHub pull request is not open with head %s (open %t, head %s): only the pull request whose head is the confirmed commit can be accepted", short(sha), state.Open, short(state.SHA))
	}
	if err := st.Check(ctx); err != nil {
		return AcceptResult{}, fmt.Errorf("the staging repository is not safe to use: %w", err)
	}
	staged, ok, err := st.BranchSHA(ctx, branch)
	if err != nil {
		return AcceptResult{}, fmt.Errorf("reading the staging repository: %w", err)
	}
	if !ok || !strings.EqualFold(staged, sha) {
		return AcceptResult{}, fmt.Errorf("the staging branch %s is %q, not the confirmed commit: import it again and review it", branch, short(staged))
	}
	stagingPull, ok, err := st.FindOpenPull(ctx, branch)
	if err != nil {
		return AcceptResult{}, fmt.Errorf("reading the staging repository: %w", err)
	}
	if !ok {
		return AcceptResult{}, fmt.Errorf("there is no open pull request for %s in the staging repository: the commit was not staged for review", branch)
	}

	var rep Report
	files := map[string]string{}
	if !merged {
		rep = verify(ctx)
		if !rep.OK {
			return AcceptResult{}, fmt.Errorf("the pull request may not be accepted: %s", strings.Join(rep.Problems, "; "))
		}
		if !strings.EqualFold(rep.Head, sha) {
			return AcceptResult{}, fmt.Errorf("the verified head is %s, not the confirmed %s", short(rep.Head), short(sha))
		}
		// What is to be recorded is worked out, and must be possible, before anything is pushed.
		date, month := prm.Now.UTC().Format("2006-01-02"), prm.Now.UTC().Format("2006-01")
		if rep.NewSignatory != nil {
			text, err := pr.ReadFile(ctx, sha, ledgerPath)
			if err != nil {
				return AcceptResult{}, fmt.Errorf("cannot read the ledger: %w", err)
			}
			updated, err := UpdateLedger(text, *rep.NewSignatory, date, prURL)
			if err != nil {
				return AcceptResult{}, err
			}
			files[ledgerPath] = updated
		}
		md, err := pr.ReadFile(ctx, sha, contributorsPath)
		if err != nil {
			return AcceptResult{}, fmt.Errorf("cannot read %s: %w", contributorsPath, err)
		}
		updated, err := UpdateContributors(md, rep.AuthorLogin, month)
		if err != nil {
			return AcceptResult{}, err
		}
		if updated != md {
			files[contributorsPath] = updated
		}
	}

	// Writes. The push comes first and stops everything if it fails.
	if !merged {
		if err := pr.Push(ctx, sha); err != nil {
			return AcceptResult{}, fmt.Errorf("pushing the commit to the primary's main: %w", err)
		}
	}
	res := AcceptResult{Head: sha}
	var failed []string
	if len(files) > 0 {
		recordBranch := fmt.Sprintf("record-contributor-%d", prm.PR)
		if err := pr.RecordBranch(ctx, sha, recordBranch, files, fmt.Sprintf("docs(contributors): record %s after GitHub pull request %d", rep.AuthorLogin, prm.PR)); err != nil {
			failed = append(failed, fmt.Sprintf("record the contributor (branch %s): %v", recordBranch, err))
		} else if url, err := pr.CreatePull(ctx, recordBranch, "docs(contributors): record "+rep.AuthorLogin,
			fmt.Sprintf("Records the contributor of GitHub pull request %d (%s) in the CLA ledger and CONTRIBUTORS.md. Made by gh-import accept; review and merge.", prm.PR, prURL)); err != nil {
			failed = append(failed, fmt.Sprintf("record the contributor (pull request for %s): %v", recordBranch, err))
		} else {
			res.RecordPull = url
		}
	}
	if err := gh.CloseWithComment(ctx, prm.PR, acceptedComment(state.AuthorLogin, sha, rep.NewSignatory != nil)); err != nil {
		failed = append(failed, fmt.Sprintf("close the GitHub pull request: %v", err))
	}
	if err := st.ClosePull(ctx, stagingPull); err != nil {
		failed = append(failed, fmt.Sprintf("close the staging pull request: %v", err))
	}
	if len(failed) > 0 {
		return res, fmt.Errorf("the commit is in the primary's main, but these steps failed (run accept again to finish the closing steps; record the contributor by hand if that failed): %s", strings.Join(failed, "; "))
	}
	return res, nil
}

func acceptedComment(login, sha string, newSignatory bool) string {
	who := "the contributor"
	if loginRe.MatchString(login) {
		who = "@" + login
	}
	c := fmt.Sprintf("Thank you, %s. This pull request has been **accepted and merged** into the project's primary repository (commit `%s`).\n\n"+
		"The project is developed in its primary repository and published here by a mirror, so the change will appear on this repository's `main` branch when the mirror next runs. "+
		"This pull request is closed rather than merged here so that it is not applied twice.", who, short(sha))
	if newSignatory {
		c += "\n\nYour acceptance of the Contributor License Agreement is recorded, and you will be listed in `CONTRIBUTORS.md`."
	}
	return c
}

// RejectParams says what to reject and why.
type RejectParams struct {
	PR                  int
	StagingBranchPrefix string
	Reason              string
}

// cleanReason keeps printable text on one paragraph's worth of lines, without control or invisible characters, and at a sane length.
func cleanReason(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r):
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if rs := []rune(out); len(rs) > 1000 {
		out = string(rs[:1000])
	}
	return out
}

// Reject closes the GitHub pull request with the reason, and the staging pull request if there is one.
func Reject(ctx context.Context, st StagingAcceptor, gh GitHubWriter, prm RejectParams) error {
	if prm.PR <= 0 || !prefixRe.MatchString(prm.StagingBranchPrefix) {
		return errors.New("reject needs a pull request number")
	}
	reason := cleanReason(prm.Reason)
	if reason == "" {
		return errors.New("a reason is required: the contributor is owed one")
	}
	state, err := gh.PullState(ctx, prm.PR)
	if err != nil {
		return fmt.Errorf("cannot read the GitHub pull request: %w", err)
	}
	if !state.Open {
		return errors.New("the GitHub pull request is not open")
	}
	if err := st.Check(ctx); err != nil {
		return fmt.Errorf("the staging repository is not safe to use: %w", err)
	}
	n, found, err := st.FindOpenPull(ctx, fmt.Sprintf("%s%d", prm.StagingBranchPrefix, prm.PR))
	if err != nil {
		return fmt.Errorf("reading the staging repository: %w", err)
	}
	who := "the contributor"
	if loginRe.MatchString(state.AuthorLogin) {
		who = "@" + state.AuthorLogin
	}
	comment := fmt.Sprintf("Thank you for the contribution, %s. After review, this pull request **will not be merged**.\n\n%s", who, reason)
	if err := gh.CloseWithComment(ctx, prm.PR, comment); err != nil {
		return fmt.Errorf("closing the GitHub pull request: %w", err)
	}
	if found {
		if err := st.ClosePull(ctx, n); err != nil {
			return fmt.Errorf("the GitHub pull request is closed, but the staging pull request could not be: %w", err)
		}
	}
	return nil
}
