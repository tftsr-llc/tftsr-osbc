// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// Report is what a restart of the signalling service did to the calls (docs/KEEP-CALLS.md).
type Report struct {
	// Kept is the number of calls that were up and go on.
	Kept int `json:"kept"`
	// Lost is the number of calls that were up and could not be brought back.
	Lost int `json:"lost"`
	// Silent is how many of Kept go on without audio: the media relay does not hold their sessions.
	Silent int `json:"silent,omitempty"`
	// Cut is the number of calls that were still being set up when the wait for them was over, and CutUrgent those of them that were calls to 911 or had an
	// emergency marker.
	Cut       int `json:"cut"`
	CutUrgent int `json:"cut_urgent"`
	// WaitedSeconds is how long the restart waited for the calls that were being set up.
	WaitedSeconds float64 `json:"waited_seconds"`
	// Problem says why calls were lost. Unknown says that there may have been more of them than Lost.
	Problem string `json:"problem,omitempty"`
	Unknown bool   `json:"unknown,omitempty"`
}

// Lines says it for a person.
func (r Report) Lines() []string {
	out := []string{fmt.Sprintf("the signalling service was restarted: %d calls that were up go on", r.Kept)}
	if r.Silent > 0 {
		out = append(out, fmt.Sprintf("%d of them go on without audio: the media relay does not hold their sessions; nothing ends them, a person or one side does", r.Silent))
	}
	if r.Lost > 0 || r.Problem != "" {
		l := Lost(r.Lost, r.Unknown) + " could not be kept"
		if r.Problem != "" {
			l += ": " + r.Problem
		}
		out = append(out, l)
	}
	if r.Cut > 0 {
		out = append(out, fmt.Sprintf("%d calls that were being set up were cut, %d of them emergency calls (after a wait of %.0f s)", r.Cut, r.CutUrgent, r.WaitedSeconds))
	}
	return out
}

// Lost is the number of calls that were lost, for a person.
func Lost(n int, unknown bool) string {
	switch {
	case unknown && n == 0:
		return "an unknown number of calls that were up"
	case unknown:
		return fmt.Sprintf("at least %d calls that were up (how many there were is not known)", n)
	}
	return fmt.Sprintf("%d calls that were up", n)
}

// ReadReport reads what the unit's own commands wrote about the restart that began at since: the wait before the stop, and what was brought back before the start. It is nil when
// they wrote nothing (a standby, a service that was down, the first restart after an upgrade).
func ReadReport(since time.Time) *Report { return ReadReportIn("", since) }

// ReadReportIn is ReadReport for a host whose files are under root.
func ReadReportIn(root string, since time.Time) *Report {
	var d Drained
	var res Result
	drained := ReadJSON(filepath.Join(root, DrainFile), &d) == nil && !d.Time.Before(since)
	restored := ReadJSON(filepath.Join(root, ResultFile), &res) == nil && !res.Time.Before(since)
	return report(d, drained, res, restored)
}

func report(d Drained, drained bool, res Result, restored bool) *Report {
	if !drained && !restored {
		return nil
	}
	var r Report
	if drained {
		r.Cut, r.CutUrgent, r.WaitedSeconds = d.Cut, d.CutUrgent, d.WaitedSeconds
	}
	if restored {
		r.Kept, r.Lost, r.Silent, r.Problem, r.Unknown = res.Calls, res.LeftOut, res.Silent, Clean(res.Problem), res.Unknown
	}
	return &r
}

// Clean keeps a text of another user's file to one printable line.
func Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), 300)]
}
