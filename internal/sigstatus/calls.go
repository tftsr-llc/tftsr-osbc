// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
	"time"
)

// Call is a call for a person to read, so that a dead one can be ended (no call is ended by time). Answered is zero, and Trunk empty, for a call that is
// being set up or of which nothing is known.
type Call struct {
	CallID   string    `json:"call_id"`
	Trunk    string    `json:"to_trunk,omitempty"`
	Answered time.Time `json:"answered_at,omitzero"`
}

// Calls gives one entry for each listed Call-ID, with what the signalling service's table live holds of the answered ones
// (`<when>|<trunk>|<Call-ID>`). A table that cannot be read still leaves the Call-IDs.
func Calls(run Run, listed []string) []Call {
	known := map[string]Call{}
	if b, err := run("kamcmd", "-s", kamailioCtl, "htable.dump", "live"); err == nil && !refused(b) {
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "value: ")
			if !ok {
				continue
			}
			p := strings.SplitN(v, "|", 3)
			if len(p) != 3 || !safeCallID(p[2]) {
				continue
			}
			at, err := strconv.ParseInt(p[0], 10, 64)
			if err != nil || at <= 0 {
				continue
			}
			c := Call{CallID: p[2], Answered: time.Unix(at, 0).UTC()}
			if p[1] != "<null>" && len(p[1]) <= 64 {
				c.Trunk = p[1]
			}
			known[c.CallID] = c
		}
	}
	out := []Call{}
	seen := map[string]bool{}
	for _, id := range listed {
		if seen[id] {
			continue
		}
		seen[id] = true
		c, ok := known[id]
		if !ok {
			c = Call{CallID: id}
		}
		out = append(out, c)
	}
	return out
}
