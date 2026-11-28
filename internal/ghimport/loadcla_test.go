// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func claRemote(t *testing.T, ledger string) (dir, tip string) {
	t.Helper()
	dir = t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, dir, "cla/VERSION", "1.0\n")
	write(t, dir, "cla/github/ledger.txt", ledger)
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "x")
	return dir, git(t, dir, "rev-parse", "HEAD")
}

// The version and the ledger come from the primary repository's main COMMIT, which is returned so the gate can require it to be the verified main.
func TestLoadCLAReadsMainNotTheWorkingTreeAndReturnsItsCommit(t *testing.T) {
	remote, tip := claRemote(t, "4242 real individual 1.0 2026-11-28 -\n")
	work := t.TempDir()
	git(t, work, "init", "-q")
	write(t, work, "cla/github/ledger.txt", "666 evil individual 1.0 2026-11-28 -\n")
	write(t, work, "cla/VERSION", "9.9\n")
	version, ledger, got, err := LoadCLA(context.Background(), work, remote)
	if err != nil {
		t.Fatal(err)
	}
	if version != "1.0" || len(ledger) != 1 || ledger[4242].Login != "real" || got != tip {
		t.Errorf("version %q ledger %v tip %q (want %q): the working tree leaked in or the tip is wrong", version, ledger, got, tip)
	}
	if ref := git(t, work, "rev-parse", "refs/gh-import/primary-main"); ref != tip {
		t.Errorf("main must be fetched into its own ref, not FETCH_HEAD: %s", ref)
	}
}

func TestLoadCLAIsNotFooledByAConcurrentPullRequestFetch(t *testing.T) {
	remote, tip := claRemote(t, "4242 real individual 1.0 2026-11-28 -\n")
	// a pull request head that carries a forged ledger
	evil := t.TempDir()
	git(t, evil, "init", "-q", "-b", "main")
	write(t, evil, "cla/VERSION", "1.0\n")
	write(t, evil, "cla/github/ledger.txt", "666 evil individual 1.0 2026-11-28 -\n")
	git(t, evil, "add", "-A")
	git(t, evil, "commit", "-q", "-m", "forged")
	git(t, evil, "update-ref", "refs/pull/9/head", "HEAD")
	work := t.TempDir()
	git(t, work, "init", "-q")
	if _, err := (&LocalGit{Dir: work, RemoteURL: evil}).FetchPullHead(context.Background(), 9); err != nil {
		t.Fatal(err)
	}
	_, ledger, got, err := LoadCLA(context.Background(), work, remote)
	if err != nil || got != tip || len(ledger) != 1 || ledger[4242].Login != "real" {
		t.Errorf("FETCH_HEAD written by another fetch must not matter: %v %q %v", ledger, got, err)
	}
}

func TestLoadCLARefusesAGitHubOrUnknownRemote(t *testing.T) {
	work := t.TempDir()
	git(t, work, "init", "-q")
	git(t, work, "remote", "add", "ghmirror", "git@github.com:tftsr-llc/tftsr-osbc.git")
	git(t, work, "remote", "add", "alias", "git@work-gh:tftsr-llc/tftsr-github-mirror.git")
	for _, r := range []string{"https://github.com/tftsr-llc/tftsr-osbc.git", "git@github.com:tftsr-llc/tftsr-osbc.git", "HTTPS://GitHub.com/x/y", "ghmirror", "alias", "no-such-remote", "-oProxyCommand=x", ""} {
		if _, _, _, err := LoadCLA(context.Background(), work, r); err == nil {
			t.Errorf("remote %q was accepted", r)
		} else if r != "no-such-remote" && r != "" && !strings.Contains(err.Error(), "primary") && !strings.Contains(err.Error(), "remote") {
			t.Errorf("remote %q: %v", r, err)
		}
	}
}

func TestLoadCLAFailsWhenTheFilesAreNotInMain(t *testing.T) {
	remote := t.TempDir()
	git(t, remote, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(remote, "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, remote, "add", "-A")
	git(t, remote, "commit", "-q", "-m", "x")
	work := t.TempDir()
	git(t, work, "init", "-q")
	if _, _, _, err := LoadCLA(context.Background(), work, remote); err == nil {
		t.Error("a main without cla/VERSION must be an error")
	}
}
