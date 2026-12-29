// SPDX-License-Identifier: AGPL-3.0-only

package hygiene

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The answer to the command "cli" of the media relay is one string, and RTPEngine aborts, with the audio of every call, when a string of an answer has 100,000 bytes: the table of its
// sessions has that from some 700 calls on. Only relay.Client.CLI sends it, for commands with a short answer (the counts of the sessions, the role of a node of a pair): nothing may
// ask for a list of sessions, send "cli" by another way, or call the program that does.
var relayCLI = regexp.MustCompile("[\"'`]cli[\"'`]|command[=:]cli|rtpengine-ctl [a-z-]|\\blist sessions\\b")

// clientCLI is the one place of relay.Client.CLI that names the command.
const clientCLI = `"command": "cli", "body": body`

func TestNobodySendsTheRelayACommandThatAborts(t *testing.T) {
	for _, bad := range []string{`"command": "cli"`, `ngtool x command=cli body=x`, `rtpengine-ctl list numsessions`, `"list sessions all"`} {
		if !relayCLI.MatchString(bad) {
			t.Errorf("%s is not found", bad)
		}
	}
	for _, dir := range []string{"cmd", "internal", "packaging", "scripts", "test"} {
		err := filepath.WalkDir(filepath.Join("..", "..", dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Base(p) == "relaycli_test.go" || strings.HasSuffix(p, ".patch") {
				return err
			}
			b, err := os.ReadFile(p) //nolint:gosec // files of this repository
			if err != nil {
				return err
			}
			for i, l := range strings.Split(string(b), "\n") {
				if p == filepath.Join("..", "..", "internal", "relay", "reap.go") {
					l = strings.ReplaceAll(l, clientCLI, "")
				}
				if relayCLI.MatchString(l) {
					t.Errorf("%s:%d: %.120s", p, i+1, l)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
