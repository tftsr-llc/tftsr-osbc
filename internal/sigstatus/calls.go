// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"bufio"
	"bytes"
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Call is a call for a person to read, so that a dead one can be ended (no call is ended by time). Answered is zero, and Trunk empty, for a call that is
// being set up or of which nothing is known; Source and Started are the address its INVITE came from and when.
type Call struct {
	CallID   string    `json:"call_id"`
	Trunk    string    `json:"to_trunk,omitempty"`
	Answered time.Time `json:"answered_at,omitzero"`
	Source   string    `json:"source,omitempty"`
	Started  time.Time `json:"started_at,omitzero"`
}

// tableOfCalls reads a table of the signalling service whose values are `<when>|<text>|<Call-ID>`. A table that cannot be read gives nothing.
func tableOfCalls(run Run, table string, each func(callID, text string, at time.Time)) {
	b, err := run("kamcmd", "-s", kamailioCtl, "htable.dump", table)
	if err != nil || refused(b) {
		return
	}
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
		each(p[2], p[1], time.Unix(at, 0).UTC())
	}
}

// Calls gives one entry for each listed Call-ID, with what the signalling service's tables hold of it: live for the answered ones (when, and the trunk) and
// src for every one (when it began, and the address it came from). A table that cannot be read still leaves the Call-IDs.
func Calls(run Run, listed []string) []Call {
	known := map[string]Call{}
	tableOfCalls(run, "live", func(id, trunk string, at time.Time) {
		c := Call{CallID: id, Answered: at}
		if trunk != "<null>" && len(trunk) <= 64 {
			c.Trunk = trunk
		}
		known[id] = c
	})
	tableOfCalls(run, "src", func(id, source string, at time.Time) {
		if _, err := netip.ParseAddr(source); err != nil {
			return
		}
		c := known[id]
		c.CallID, c.Source, c.Started = id, source, at
		known[id] = c
	})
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

// RingingLongAge is how long a call rings before it is reported (alarm calls.ringing.long). Nothing is done to it: a 911 call may wait that long in a queue.
const RingingLongAge = 10 * time.Minute

// maxRingingSources is how many addresses the status names.
const maxRingingSources = 20

// Ringing is how many calls from one address have rung for longer than RingingLongAge.
type Ringing struct {
	Source string `json:"source"`
	Calls  int    `json:"calls"`
}

// RingingLong counts, by source, the listed calls that are not answered and began RingingLongAge ago or more: the address with the most first.
func RingingLong(calls []Call, now time.Time) []Ringing {
	n := map[string]int{}
	for _, c := range calls {
		if c.Answered.IsZero() && !c.Started.IsZero() && now.Sub(c.Started) >= RingingLongAge {
			n[c.Source]++
		}
	}
	out := []Ringing{}
	for source, calls := range n {
		out = append(out, Ringing{Source: source, Calls: calls})
	}
	slices.SortFunc(out, func(a, b Ringing) int { return cmp.Or(b.Calls-a.Calls, strings.Compare(a.Source, b.Source)) })
	return out[:min(len(out), maxRingingSources)]
}
