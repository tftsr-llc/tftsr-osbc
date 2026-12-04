// SPDX-License-Identifier: AGPL-3.0-only

package crl

import (
	"context"
	"sort"
	"time"
)

// RefreshEvery is how often a context's lists are fetched again (the owner's rule: every 6 hours). A fetch that failed is tried again at every run.
const RefreshEvery = 6 * time.Hour

// FetchEntry is what the fetcher says of one context: never a path, and an error is a fixed set of words.
type FetchEntry struct {
	Context string    `json:"context"`
	LastTry time.Time `json:"last_try,omitzero"`
	LastOK  time.Time `json:"last_ok,omitzero"`
	Error   string    `json:"error,omitempty"`
}

// FetchStatus is what the fetcher publishes.
type FetchStatus struct {
	Time    time.Time    `json:"time"`
	Entries []FetchEntry `json:"entries"`
}

// Fetch refreshes, into staging, the contexts whose lists are due (none staged, the last refresh older than RefreshEvery, or the last try failed).
func Fetch(ctx context.Context, staging string, srcs []Source, prev FetchStatus, now time.Time) FetchStatus {
	before := map[string]FetchEntry{}
	for _, e := range prev.Entries {
		before[e.Context] = e
	}
	out := FetchStatus{Time: now}
	// the ones that waited longest first: a slow address at the top of the configuration cannot keep the others from ever being fetched
	order := append([]Source(nil), srcs...)
	sort.SliceStable(order, func(i, j int) bool { return before[order[i].Context].LastTry.Before(before[order[j].Context].LastTry) })
	for _, s := range order {
		e := before[s.Context]
		e.Context = s.Context
		if ctx.Err() != nil {
			if e.Error == "" && !e.LastOK.IsZero() && now.Sub(e.LastOK) < RefreshEvery {
				out.Entries = append(out.Entries, e) // not due anyway
				continue
			}
			e.Error = "not tried: out of time" // said, so the alarm can show it
			out.Entries = append(out.Entries, e)
			continue
		}
		if e.LastOK.IsZero() || e.Error != "" || now.Sub(e.LastOK) >= RefreshEvery || Cached(staging, s.Context, now).State == Missing {
			e.LastTry = now
			if fetchHook != nil {
				fetchHook(s.Context)
			}
			if res := Refresh(ctx, s, staging, now); res.Err != nil {
				e.Error = res.Err.Error()
			} else {
				e.Error, e.LastOK = "", now
			}
		}
		out.Entries = append(out.Entries, e)
	}
	sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].Context < out.Entries[j].Context })
	return out
}

// Entry is what is installed for one context.
type Entry struct {
	Context    string    `json:"context"`
	State      State     `json:"state"`
	Lists      int       `json:"lists"`
	NextUpdate time.Time `json:"next_update,omitzero"`
}

// InstallStatus is what the installer publishes. Kept is the contexts whose list the profile may name now; Rendered is the ones the profile named when it was
// last rendered, which is what the signalling service has loaded: when they differ the profile has to be rendered again.
type InstallStatus struct {
	Time     time.Time `json:"time"`
	Entries  []Entry   `json:"entries"`
	Kept     []string  `json:"kept"`
	Rendered []string  `json:"rendered"`
}

// Installed says what is installed in final for the sources.
func Installed(final string, srcs []Source, rendered []string, now time.Time) InstallStatus {
	out := InstallStatus{Time: now, Rendered: append([]string{}, rendered...), Kept: []string{}}
	for _, s := range srcs {
		c := Cached(final, s.Context, now)
		out.Entries = append(out.Entries, Entry{Context: s.Context, State: c.State, Lists: c.Lists, NextUpdate: c.NextUpdate})
	}
	sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].Context < out.Entries[j].Context })
	for c := range Kept(final, srcs, now) {
		out.Kept = append(out.Kept, c)
	}
	sort.Strings(out.Kept)
	sort.Strings(out.Rendered)
	return out
}

// fetchHook is for the tests: it is called before a context is fetched.
var fetchHook func(context string)
