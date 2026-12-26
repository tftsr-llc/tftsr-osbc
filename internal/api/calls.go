// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// CallInfo is a call that is up or being set up. Source is the address it came from. For an answered one, AnsweredAt and the age since then, and ToTrunk; one that
// is Ringing has the age since it began. Only the Call-ID is there for one of which nothing is known.
type CallInfo struct {
	CallID     string     `json:"call_id"`
	ToTrunk    string     `json:"to_trunk,omitempty"`
	AnsweredAt *time.Time `json:"answered_at,omitempty"`
	AgeSeconds *int64     `json:"age_seconds,omitempty"`
	Source     string     `json:"source,omitempty"`
	Ringing    bool       `json:"ringing,omitempty"`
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
	// the answered ones, then the ringing ones, each the oldest first; what has no age goes last
	rank := func(c sigstatus.Call) (int, time.Time) {
		switch {
		case !c.Answered.IsZero():
			return 0, c.Answered
		case !c.Started.IsZero():
			return 1, c.Started
		}
		return 2, time.Time{}
	}
	slices.SortStableFunc(calls, func(a, b sigstatus.Call) int {
		ra, ta := rank(a)
		rb, tb := rank(b)
		return cmp.Or(ra-rb, ta.Compare(tb))
	})
	out := CallsResponse{ListedAt: d.Time.UTC(), Calls: make([]CallInfo, 0, len(calls))}
	age := func(since time.Time) *int64 {
		n := int64(max(s.deps.Now().Sub(since), 0) / time.Second)
		return &n
	}
	for _, c := range calls {
		i := CallInfo{CallID: c.CallID, ToTrunk: c.Trunk, Source: c.Source}
		switch {
		case !c.Answered.IsZero():
			at := c.Answered.UTC()
			i.AnsweredAt, i.AgeSeconds = &at, age(at)
		case !c.Started.IsZero():
			i.Ringing, i.AgeSeconds = true, age(c.Started)
		}
		out.Calls = append(out.Calls, i)
	}
	return out, nil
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
