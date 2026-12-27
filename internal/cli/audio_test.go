// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// A commit or a rollback that would cut live audio is refused, and at a terminal the phrase of the refusal is asked for; a script is only told.
func TestTheShellAsksForThePhraseThatAllowsAudioToBeCut(t *testing.T) {
	const phrase = "3 CALLS LOSE THEIR AUDIO"
	for name, c := range map[string]struct {
		typed       string
		interactive bool
		ok          bool
	}{
		"the phrase":    {phrase + "\n", true, true},
		"something":     {"yes\n", true, false},
		"nothing":       {"\n", true, false},
		"from a script": {phrase + "\n", false, false},
	} {
		e := newEnv(t)
		e.user("alice", auth.RoleAdmin)
		s, out, _ := e.loggedIn("alice")
		ran := 0
		var said []string
		s.Interactive = c.interactive
		s.In = bufio.NewReader(strings.NewReader(c.typed))
		err := s.allowAudio(func(p string) error {
			said = append(said, p)
			if p != phrase {
				return &APIError{Status: 409, Code: "audio_at_risk", Message: `nothing was done: 3 calls lose their audio. To go on all the same, confirm with "` + phrase + `"`}
			}
			ran++
			return nil
		})
		if (err == nil) != c.ok || (ran == 1) != c.ok || said[0] != "" {
			t.Errorf("%s: %v %q", name, err, said)
		}
		if c.interactive && !strings.Contains(out.String(), phrase) {
			t.Errorf("%s: the refusal is not shown: %s", name, out.String())
		}
	}
}
