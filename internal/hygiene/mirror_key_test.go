// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The mirror must push as the repository's deploy key and as nothing else. An ssh configuration or agent that offers the owner's own key
// would push as the owner (GitHub then blocks it, but the script must never try). A stand-in ssh records how it was called and answers
// the way GitHub does: a deploy key is greeted with the repository's name, a user key with the user's.
func fakeSSH(t *testing.T, greeting string) (ssh, argsFile, key string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	ssh = filepath.Join(dir, "ssh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + argsFile + "'\necho \"" + greeting + "\" >&2\nexit 1\n"
	if err := os.WriteFile(ssh, []byte(script), 0o700); err != nil { //nolint:gosec // a test stand-in
		t.Fatal(err)
	}
	key = filepath.Join(dir, "deploy_key")
	if err := os.WriteFile(key, []byte("not a real key"), 0o600); err != nil {
		t.Fatal(err)
	}
	return ssh, argsFile, key
}

func checkKey(t *testing.T, f mirrorFixture, greeting string) (out, args string, err error) {
	t.Helper()
	ssh, argsFile, key := fakeSSH(t, greeting)
	env := append([]string{}, f.env...)
	env = append(env, "MIRROR_REMOTE=git@github.com:tftsr-llc/tftsr-osbc.git", "MIRROR_SSH="+ssh, "MIRROR_SSH_KEY="+key)
	out, err = sh(t, f.work, env, "sh", f.script, "--check-key")
	b, _ := os.ReadFile(argsFile) //nolint:gosec // our own temp file
	return out, string(b), err
}

func TestTheMirrorAcceptsAKeyThatGitHubGreetsAsTheRepositorysDeployKey(t *testing.T) {
	f := newMirror(t)
	out, args, err := checkKey(t, f, "Hi tftsr-llc/tftsr-osbc! You've successfully authenticated, but GitHub does not provide shell access.")
	if err != nil {
		t.Fatalf("a deploy key of this repository must be accepted: %v: %s", err, out)
	}
	for _, want := range []string{"-F /dev/null", "IdentityAgent=none", "IdentitiesOnly=yes", "BatchMode=yes", "StrictHostKeyChecking=yes", "-i "} {
		if !strings.Contains(args, want) {
			t.Errorf("ssh must be called with %q so the owner's configuration and agent cannot supply another key; it was called: %s", want, args)
		}
	}
}

func TestTheMirrorRefusesAKeyThatIsAUsersOrAnotherRepositorys(t *testing.T) {
	f := newMirror(t)
	for name, greeting := range map[string]string{
		"a user's key (the owner's own)":  "Hi armconsol! You've successfully authenticated, but GitHub does not provide shell access.",
		"another repository's deploy key": "Hi tftsr-llc/other-repo! You've successfully authenticated, but GitHub does not provide shell access.",
		"a look-alike repository":         "Hi tftsr-llc/tftsr-osbc-evil! You've successfully authenticated, but GitHub does not provide shell access.",
		"no greeting at all":              "Permission denied (publickey).",
	} {
		out, _, err := checkKey(t, f, greeting)
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if !strings.Contains(out, "deploy key") {
			t.Errorf("%s: the refusal must say the key is not the repository's deploy key: %s", name, out)
		}
	}
}

func TestThePushPathCallsTheSameCheckBeforeAnythingIsSent(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, mirrorScript)) //nolint:gosec // our own script
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i, j := strings.Index(s, "*) check_key\n"), strings.Index(s, "push $dry")
	if i < 0 || j < 0 || i > j {
		t.Errorf("the identity check must run before the push (check at %d, push at %d)", i, j)
	}
}
