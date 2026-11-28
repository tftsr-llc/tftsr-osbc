// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The project's own Gitea server is where pull requests are preferred (owner decision, 2026-11-28). Its address is named in the two
// files that tell contributors where to go, and nowhere else: every other mention of an internal host stays out of the public tree.
func TestTheGiteaAddressIsNamedOnlyWhereContributorsAreSentThere(t *testing.T) {
	host := "gogs." + "tftsr.com" // built from parts so this file does not match its own scan
	allowed := map[string]bool{"CONTRIBUTING.md": true, "README.md": true}
	out, err := exec.CommandContext(context.Background(), "git", "-C", root, "ls-files", "-z").Output() //nolint:gosec // fixed arguments
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		b, rerr := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // our own tracked files
		if rerr != nil || !strings.Contains(string(b), host) {
			continue
		}
		seen[name] = true
		if !allowed[name] {
			t.Errorf("%s names the Gitea host: only CONTRIBUTING.md and README.md may", name)
		}
	}
	for name := range allowed {
		if !seen[name] {
			t.Errorf("%s must tell contributors that pull requests are preferred on the project's Gitea server (https://%s/sarman/tftsr-osbc)", name, host)
		}
	}
}

func TestContributingSaysWhereToSendPullRequestsAndWhyGitHubIsSlower(t *testing.T) {
	c := read(t, "CONTRIBUTING.md")
	for _, must := range []string{"preferred", "https://github.com/tftsr-llc/tftsr-osbc", "mirror", "imported", "support@tftsr.com", "Self-registration is disabled"} {
		if !strings.Contains(c, must) {
			t.Errorf("CONTRIBUTING.md does not mention %q", must)
		}
	}
}
