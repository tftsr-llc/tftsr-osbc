// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// CallInfo is a call that is up. ToTrunk, AnsweredAt and AgeSeconds are absent for one that is being set up, or of which nothing is known.
type CallInfo struct {
	CallID     string     `json:"call_id"`
	ToTrunk    string     `json:"to_trunk,omitempty"`
	AnsweredAt *time.Time `json:"answered_at,omitempty"`
	AgeSeconds *int64     `json:"age_seconds,omitempty"`
}

// CallsResponse is the list of the calls, the oldest first, as of ListedAt (it is made every 30 s).
type CallsResponse struct {
	ListedAt time.Time  `json:"listed_at"`
	Calls    []CallInfo `json:"calls"`
}

func (s *Server) callList(*Call) (any, error) {
	if s.deps.Calls == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host does not list its calls")
	}
	d, err := s.deps.Calls()
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "unavailable", "no current list of the calls is published")
	}
	calls := slices.Clone(d.Calls)
	slices.SortStableFunc(calls, func(a, b sigstatus.Call) int {
		if a.Answered.IsZero() || b.Answered.IsZero() { // what has no age goes last
			return boolToInt(a.Answered.IsZero()) - boolToInt(b.Answered.IsZero())
		}
		return a.Answered.Compare(b.Answered)
	})
	out := CallsResponse{ListedAt: d.Time.UTC(), Calls: make([]CallInfo, 0, len(calls))}
	for _, c := range calls {
		i := CallInfo{CallID: c.CallID, ToTrunk: c.Trunk}
		if !c.Answered.IsZero() {
			at, age := c.Answered.UTC(), int64(max(s.deps.Now().Sub(c.Answered), 0)/time.Second)
			i.AnsweredAt, i.AgeSeconds = &at, &age
		}
		out.Calls = append(out.Calls, i)
	}
	return out, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const callsFullAlarm = "license.calls.full"

// callsFullDetail says that a hard number of calls is reached: the next call is refused, a 911 call included. A paid license's number is not hard for a 911
// call, and so raises nothing here (a refused regular call raises invite.refused).
func callsFullDetail(l LicenseStatus, up int) string {
	e := license.Entitlements{Edition: l.Edition, Unlimited: l.Unlimited, MaxSessions: l.MaxSessions}
	if l.Edition == "" || e.EmergencyOverCap() {
		return ""
	}
	if n := e.SessionCap(); n > 0 && up >= n {
		return fmt.Sprintf("%d calls are up and the limit is %d: the next call is refused, a 911 call included (see calls list)", up, n)
	}
	return ""
}
