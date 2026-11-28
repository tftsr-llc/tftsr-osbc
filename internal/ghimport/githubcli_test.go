// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// canned answers shaped like GitHub's REST API (pages are what `gh api --paginate --slurp` returns: an array of pages).
func runner(answers map[string]string, calls *[]string) func(context.Context, ...string) ([]byte, error) {
	return func(_ context.Context, args ...string) ([]byte, error) {
		key := strings.Join(args, " ")
		*calls = append(*calls, key)
		for k, v := range answers {
			if strings.Contains(key, k) {
				return []byte(v), nil
			}
		}
		return nil, errors.New("no canned answer for " + key)
	}
}

func TestTheGitHubAdapterMapsThePullRequest(t *testing.T) {
	var calls []string
	c := &GitHubCLI{Repo: "tftsr-llc/tftsr-osbc", Run: runner(map[string]string{
		"repos/tftsr-llc/tftsr-osbc/pulls/7": `{"state":"open","merged":false,"draft":false,"body":"hi","commits":2,
			"base":{"ref":"main"},"head":{"sha":"` + headSHA + `","ref":"my-branch","repo":{"full_name":"someone/fork"}},"user":{"login":"newbie","id":4242}}`,
	}, &calls)}
	pr, err := c.PullRequest(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	want := PullRequest{Number: 7, State: "open", BaseRef: "main", HeadSHA: headSHA, HeadRepo: "someone/fork", HeadRef: "my-branch", AuthorLogin: "newbie", AuthorID: 4242, Body: "hi", Commits: 2}
	if pr != want {
		t.Errorf("got %+v want %+v", pr, want)
	}
}

func TestAPullRequestFromADeletedForkHasNoHeadRepoAndIsRefused(t *testing.T) {
	var calls []string
	c := &GitHubCLI{Repo: "o/r", Run: runner(map[string]string{"pulls/7": `{"state":"open","base":{"ref":"main"},"head":{"sha":"` + headSHA + `","repo":null},"user":{"login":"n","id":1}}`}, &calls)}
	if _, err := c.PullRequest(context.Background(), 7); err == nil {
		t.Error("a pull request whose fork is gone must be an error: its runs cannot be matched")
	}
}

func TestTheGitHubAdapterMapsCommitsWithUnlinkedAuthors(t *testing.T) {
	var calls []string
	c := &GitHubCLI{Repo: "o/r", Run: runner(map[string]string{"pulls/7/commits": `[[
		{"sha":"` + headSHA + `","commit":{"author":{"email":"n@example.org"},"message":"fix\n\nSigned-off-by: N <n@example.org>"},"parents":[{"sha":"a"}],"author":{"login":"newbie","id":4242}},
		{"sha":"` + strings.Repeat("3", 40) + `","commit":{"author":{"email":"x@example.org"},"message":"m"},"parents":[{"sha":"a"},{"sha":"b"}],"author":null}]]`}, &calls)}
	got, err := c.Commits(context.Background(), 7)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if got[0].AuthorID != 4242 || got[0].Parents != 1 || got[1].AuthorID != 0 || got[1].Parents != 2 || got[1].AuthorEmail != "x@example.org" {
		t.Errorf("mapped wrongly: %+v", got)
	}
	if !strings.Contains(strings.Join(calls, "|"), "--paginate") || !strings.Contains(strings.Join(calls, "|"), "--slurp") {
		t.Errorf("commits must be listed with --paginate --slurp: %v", calls)
	}
}

func TestTheGitHubAdapterMapsRunsAndJobs(t *testing.T) {
	var calls []string
	c := &GitHubCLI{Repo: "o/r", Run: runner(map[string]string{
		"actions/workflows/ci.yml/runs": `[{"workflow_runs":[{"id":10,"path":".github/workflows/ci.yml","event":"pull_request","status":"completed","conclusion":"success",
			"head_sha":"` + headSHA + `","head_branch":"my-branch","head_repository":{"full_name":"someone/fork"},"pull_requests":[],"run_number":3,"run_attempt":2}]}]`,
		"actions/runs/10/jobs": `[{"jobs":[{"name":"go","conclusion":"success"},{"name":"integration","conclusion":null}]}]`,
	}, &calls)}
	runs, err := c.WorkflowRuns(context.Background(), ".github/workflows/ci.yml", "pull_request", headSHA)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%v %v", runs, err)
	}
	r := runs[0]
	if r.ID != 10 || r.HeadRepo != "someone/fork" || r.HeadBranch != "my-branch" || r.RunAttempt != 2 || r.Path != ".github/workflows/ci.yml" {
		t.Errorf("run mapped wrongly: %+v", r)
	}
	if !strings.Contains(strings.Join(calls, "|"), "head_sha="+headSHA) || !strings.Contains(strings.Join(calls, "|"), "event=pull_request") {
		t.Errorf("the runs query must filter by event and head_sha: %v", calls)
	}
	jobs, err := c.Jobs(context.Background(), 10)
	if err != nil || len(jobs) != 2 || jobs[1].Conclusion != "" {
		t.Errorf("jobs: %v %v", jobs, err)
	}
}

func TestTheGitHubAdapterRefusesAHostileRepoOrPath(t *testing.T) {
	var calls []string
	for _, repo := range []string{"", "a", "a/b/c", "a/b;rm -rf", "-x/y", "a/b c", "../x"} {
		c := &GitHubCLI{Repo: repo, Run: runner(map[string]string{"": "{}"}, &calls)}
		if _, err := c.PullRequest(context.Background(), 1); err == nil {
			t.Errorf("repo %q was accepted", repo)
		}
	}
	c := &GitHubCLI{Repo: "o/r", Run: runner(map[string]string{"": "[]"}, &calls)}
	if _, err := c.WorkflowRuns(context.Background(), "../../x", "pull_request", ""); err == nil {
		t.Error("a workflow path with .. was accepted")
	}
	if _, err := c.WorkflowRuns(context.Background(), ".github/workflows/ci.yml", "pull_request&x=1", ""); err == nil {
		t.Error("an event with a query separator was accepted")
	}
	if _, err := c.WorkflowRuns(context.Background(), ".github/workflows/ci.yml", "pull_request", "not-a-sha"); err == nil {
		t.Error("a malformed head sha was accepted")
	}
}

func TestTheMainTipIsRead(t *testing.T) {
	var calls []string
	c := &GitHubCLI{Repo: "o/r", Branch: "main", Run: runner(map[string]string{"git/ref/heads/main": `{"object":{"sha":"` + mainSHA + `"}}`}, &calls)}
	got, err := c.MainTip(context.Background())
	if err != nil || got != mainSHA {
		t.Errorf("%q %v", got, err)
	}
}

func TestEveryGHCallIsPinnedToGitHubDotCom(t *testing.T) {
	var calls []string
	c := &GitHubCLI{Repo: "o/r", Branch: "main", Run: runner(map[string]string{"": `{"object":{"sha":"` + mainSHA + `"}}`}, &calls)}
	if _, err := c.MainTip(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(calls) == 0 || !strings.Contains(calls[0], "--hostname github.com") {
		t.Errorf("gh must be pinned to github.com (GH_HOST must not redirect it): %v", calls)
	}
}

func TestPullsFromAHeadListsEveryStateAndRejectsOddNames(t *testing.T) {
	var calls []string
	c := &GitHubCLI{Repo: "o/r", Run: runner(map[string]string{"pulls?": `[[{"number":7},{"number":9}]]`}, &calls)}
	got, err := c.PullsFromHead(context.Background(), "someone/fork", "my-branch")
	if err != nil || len(got) != 2 || got[0] != 7 || got[1] != 9 {
		t.Fatalf("%v %v", got, err)
	}
	joined := strings.Join(calls, "|")
	if !strings.Contains(joined, "state=all") || !strings.Contains(joined, "head=someone:my-branch") {
		t.Errorf("must list all states for the fork's branch: %v", calls)
	}
	for _, ref := range []string{"a b", "x&y=1", "../x", "", "a;b"} {
		if _, err := c.PullsFromHead(context.Background(), "someone/fork", ref); err == nil {
			t.Errorf("branch %q was accepted", ref)
		}
	}
	if _, err := c.PullsFromHead(context.Background(), "nofork", "b"); err == nil {
		t.Error("a head repository that is not owner/name was accepted")
	}
}
