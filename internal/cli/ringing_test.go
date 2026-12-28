// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

// A commit or a rollback under a ringing 911 call is refused; at a terminal the phrase of the refusal is asked for, after the one for the audio when that is needed
// too, and neither is asked for twice. A script is only told.
func TestTheShellAsksForThePhraseThatCutsARingingCall(t *testing.T) {
	const audio, ringing = "3 CALLS LOSE THEIR AUDIO", keepcalls.CutRingingPhrase
	refuse := (&keepcalls.RingingError{Calls: 1}).Error()
	for name, c := range map[string]struct {
		typed       string
		interactive bool
		both, ok    bool
	}{
		"the phrase":      {ringing + "\n", true, false, true},
		"something":       {"yes\n", true, false, false},
		"nothing":         {"\n", true, false, false},
		"from a script":   {ringing + "\n", false, false, false},
		"the two phrases": {audio + "\n" + ringing + "\n", true, true, true},
		"the audio only":  {audio + "\n\n", true, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.user("alice", auth.RoleAdmin)
			s, out, _ := e.loggedIn("alice")
			s.Interactive = c.interactive
			s.In = bufio.NewReader(strings.NewReader(c.typed))
			ran := 0
			err := s.allowCuts(func(a, r string) error {
				if c.both && a != audio {
					return &APIError{Status: 409, Code: "audio_at_risk", Message: `nothing was done: 3 calls lose their audio. To go on all the same, confirm with "` + audio + `"`}
				}
				if r != ringing {
					return &APIError{Status: 409, Code: "ringing_911", Message: refuse}
				}
				ran++
				return nil
			})
			if (err == nil) != c.ok || (ran == 1) != c.ok {
				t.Errorf("%v, ran %d: %s", err, ran, out.String())
			}
			if c.interactive && !c.both && !strings.Contains(out.String(), ringing) {
				t.Errorf("the refusal is not shown: %s", out.String())
			}
			if n := strings.Count(out.String(), "3 calls lose their audio"); c.both && n != 1 {
				t.Errorf("asked for the audio %d times: %s", n, out.String())
			}
		})
	}
}
