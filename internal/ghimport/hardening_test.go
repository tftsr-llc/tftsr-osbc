// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheRefusalsOfThePusherAreItsOwnNotGits(t *testing.T) {
	dir, mainSHA, prSHA, _ := fixture(t)
	remote := bare(t)
	pu := &GitPusher{Dir: dir, URL: remote, Token: "t"}
	ctx := context.Background()
	ref := "refs/gh-import/7/" + prSHA
	git(t, dir, "update-ref", ref, prSHA)
	if err := pu.Push(ctx, "", mainSHA+":refs/heads/main"); err != nil {
		t.Fatal(err)
	}
	if err := pu.Push(ctx, "", ref+":refs/heads/gh-pr-7"); err != nil {
		t.Fatal(err)
	}
	// every one of these would WORK if it reached git: the refs exist and the remote holds the expected values
	for _, spec := range []string{"+" + ref + ":refs/heads/gh-pr-7", "+" + mainSHA + ":refs/heads/main", ref + ":refs/heads/other", ref + ":refs/tags/v1"} {
		err := pu.Push(ctx, "", spec)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("refspec %q must be refused by the pusher itself, got %v", spec, err)
		}
	}
	for _, lease := range []string{"refs/heads/main:" + mainSHA, "refs/heads/gh-pr-7", "refs/heads/gh-pr-7:abc", "refs/tags/v1:" + mainSHA} {
		err := pu.Push(ctx, lease, ref+":refs/heads/gh-pr-7")
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("lease %q must be refused by the pusher itself, got %v", lease, err)
		}
	}
}

func TestAPushErrorNeverCarriesTheToken(t *testing.T) {
	dir, mainSHA, _, _ := fixture(t)
	pu := &GitPusher{Dir: dir, URL: "http://127.0.0.1:1/SECRETTOKEN.git", Token: "SECRETTOKEN"}
	err := pu.Push(context.Background(), "", mainSHA+":refs/heads/main")
	if err == nil {
		t.Fatal("pushing to a closed port cannot succeed")
	}
	if strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Errorf("the token leaked into the error: %v", err)
	}
}

func TestThePushCommandIsIsolatedAndScopesTheTokenToTheStagingURL(t *testing.T) {
	pu := &GitPusher{Dir: "/x", URL: "https://gitea.example/sarman/tftsr-osbc-import.git", Token: "TOK"}
	args, env := pu.command("", "refs/gh-import/7/"+strings.Repeat("a", 40)+":refs/heads/gh-pr-7")
	joined := strings.Join(args, " ")
	for _, want := range []string{"http.followRedirects=false", "credential.helper=", "protocol.ext.allow=never", "core.hooksPath=/dev/null"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the push must be run with %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "TOK") {
		t.Errorf("the token must not be on the command line: %s", joined)
	}
	e := strings.Join(env, "\n")
	for _, want := range []string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_KEY_0=http.https://gitea.example/sarman/tftsr-osbc-import.git.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: token TOK"} {
		if !strings.Contains(e, want) {
			t.Errorf("the environment lacks %q", want)
		}
	}
}

// The owner's own git configuration (insteadOf rewrites, credential helpers) must not steer a fetch from GitHub.
func TestFetchIgnoresTheOwnersGlobalGitConfig(t *testing.T) {
	dir, _, prSHA, _ := fixture(t)
	home := t.TempDir()
	cfg := "[url \"/nonexistent-elsewhere/\"]\n\tinsteadOf = " + dir + "\n"
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	scratch := t.TempDir()
	git(t, scratch, "init", "-q")
	got, err := (&LocalGit{Dir: scratch, RemoteURL: dir}).FetchPullHead(context.Background(), 7)
	if err != nil || got != prSHA {
		t.Errorf("a global insteadOf must not redirect the fetch: %q %v", got, err)
	}
}

func TestParseRemoteURL(t *testing.T) {
	good := map[string][2]string{
		"https://gitea.example/sarman/tftsr-osbc.git":        {"gitea.example", "sarman/tftsr-osbc"},
		"https://gitea.example/sarman/tftsr-osbc":            {"gitea.example", "sarman/tftsr-osbc"},
		"https://gitea.example:8443/sarman/tftsr-osbc.git/":  {"gitea.example", "sarman/tftsr-osbc"},
		"ssh://git@gitea.example:2222/sarman/tftsr-osbc.git": {"gitea.example", "sarman/tftsr-osbc"},
		"git@gitea.example:sarman/tftsr-osbc.git":            {"gitea.example", "sarman/tftsr-osbc"},
		"HTTPS://Gitea.Example/Sarman/Tftsr-Osbc.git":        {"gitea.example", "Sarman/Tftsr-Osbc"},
	}
	for in, want := range good {
		host, repo, err := ParseRemoteURL(in)
		if err != nil || host != want[0] || repo != want[1] {
			t.Errorf("%q: got %q %q %v, want %v", in, host, repo, err, want)
		}
	}
	for _, in := range []string{"", "/some/local/path", "https://gitea.example/onlyone", "https://gitea.example/a/b/c", "https://u:p@gitea.example/a/b", "file:///x/y/z", "gitea.example", "-oProxyCommand=x"} {
		if _, _, err := ParseRemoteURL(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func TestPrimaryRemoteReadsAConfiguredRemoteOnly(t *testing.T) {
	work := t.TempDir()
	git(t, work, "init", "-q")
	git(t, work, "remote", "add", "origin", "https://gitea.example/sarman/tftsr-osbc.git")
	host, repo, err := PrimaryRemote(context.Background(), work, "origin")
	if err != nil || host != "gitea.example" || repo != "sarman/tftsr-osbc" {
		t.Errorf("%q %q %v", host, repo, err)
	}
	for _, r := range []string{"missing", "", "-x", "https://gitea.example/a/b.git"} {
		if _, _, err := PrimaryRemote(context.Background(), work, r); err == nil {
			t.Errorf("remote %q was accepted: only a configured remote name is", r)
		}
	}
}

func TestSameHost(t *testing.T) {
	for url, want := range map[string]bool{
		"https://gitea.example":              true,
		"https://GITEA.example/":             true,
		"https://gitea.example:8443":         true,
		"https://gitea.example.evil.com":     false,
		"https://evil.example":               false,
		"https://gitea.example@evil.example": false,
		"https://evil.example/gitea.example": false,
		"http://gitea.example":               false,
		"":                                   false,
	} {
		if got := SameHost(url, "gitea.example"); got != want {
			t.Errorf("SameHost(%q) = %t, want %t", url, got, want)
		}
	}
}
