// SPDX-License-Identifier: AGPL-3.0-only

package crl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	Live       bool      `json:"live,omitempty"`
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
		out.Entries = append(out.Entries, Entry{Context: s.Context, State: c.State, Lists: c.Lists, NextUpdate: c.NextUpdate, Live: s.Live})
	}
	sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].Context < out.Entries[j].Context })
	var profiled []Source
	for _, s := range srcs {
		if !s.Live {
			profiled = append(profiled, s)
		}
	}
	for c := range Kept(final, profiled, now) {
		out.Kept = append(out.Kept, c)
	}
	sort.Strings(out.Kept)
	sort.Strings(out.Rendered)
	return out
}

// fetchHook is for the tests: it is called before a context is fetched.
var fetchHook func(context string)

const (
	// FetchStatusMaxAge and InstallStatusMaxAge are how old a published state may be and still be believed: the fetcher runs every hour, the installer every
	// five minutes.
	FetchStatusMaxAge   = 3 * time.Hour
	InstallStatusMaxAge = 30 * time.Minute
	maxStatus           = 1 << 20
)

// ErrStatusStale says a published state is older than it may be: the program that writes it is not running.
var ErrStatusStale = errors.New("the state is old")

func readStatus(path string, v any, at func() time.Time, maxAge time.Duration, now time.Time) error {
	b, err := readRegular(path, maxStatus)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("the state cannot be read")
	}
	switch t := at(); {
	case t.After(now.Add(5 * time.Minute)):
		return errors.New("the state is from the future")
	case now.Sub(t) >= maxAge:
		return ErrStatusStale
	}
	return nil
}

// ReadFetchStatus reads what the fetcher published.
func ReadFetchStatus(path string, now time.Time) (FetchStatus, error) {
	var st FetchStatus
	err := readStatus(path, &st, func() time.Time { return st.Time }, FetchStatusMaxAge, now)
	return st, err
}

// ReadInstallStatus reads what the installer published.
func ReadInstallStatus(path string, now time.Time) (InstallStatus, error) {
	var st InstallStatus
	err := readStatus(path, &st, func() time.Time { return st.Time }, InstallStatusMaxAge, now)
	return st, err
}
