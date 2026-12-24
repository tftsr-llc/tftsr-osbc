// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

const cliTestKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f vera@laptop"

func TestTheSSHKeysOfAUser(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	e.user("vera", auth.RoleViewer)
	file := filepath.Join(e.dir, "id.pub")
	private := filepath.Join(e.dir, "id")
	for p, s := range map[string]string{file: cliTestKey + "\n", private: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, out, _ := e.loggedIn("alice")
	fails(t, s, "user key add vera "+private, "this is a private key")
	fails(t, s, "user key add vera "+e.dir, "not a file of a public key")
	run(t, s, "user key add vera "+file, "user key list vera")
	fp := regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}`).FindString(out.String())
	if fp == "" || !strings.Contains(out.String(), "vera@laptop") || !strings.Contains(out.String(), "never") {
		t.Fatal(out)
	}
	// one's own: the password is asked for
	v, _, _ := e.shell(pw+" two", "wrong password here", pw+" two")
	run(t, v, "login vera")
	fails(t, v, "user key remove vera "+fp, "not your password")
	run(t, v, "user key remove vera "+fp)
	fails(t, v, "user key list alice", "not permitted")
}
