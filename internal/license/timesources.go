// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"os"
	"regexp"
	"strings"
)

// A subscription license requires that the host takes its time from two public sources and from no other (docs/LICENSING.md, "Subscription licenses:
// Internet access and time sources"): the clock guard trusts a clock that the kernel calls synchronised, so whoever chooses the time source could move
// the clock. The image ships a chrony configuration with exactly those sources. This is the monitor: it reads the chrony configuration and says when it
// names another source or a way to get one. It only says so: nothing is locked or switched off by it.

// The states of the check.
const (
	TimeSourcesOK         = "ok"
	TimeSourcesUnexpected = "unexpected"  // a source other than the two, or a way to get one
	TimeSourcesMissing    = "missing"     // chrony is configured and has neither required source
	TimeSourcesNotChecked = "not_checked" // /etc/chrony.conf is absent or cannot be read (another daemon, or chronyd started with another file, is not seen)
)

// maxChronyConf bounds the configuration that is read.
const maxChronyConf = 64 << 10

// maxOffending bounds the directives named.
const maxOffending = 8

// TimeSources is what the check found.
type TimeSources struct {
	State string
	// Offending are the directives (never anything else from the file) that name a source or a way to get one that is not allowed, each once, in the
	// order they were found.
	Offending []string
}

var (
	requiredGoogle = "time.google.com"
	requiredPool   = regexp.MustCompile(`^[0-3]\.rhel\.pool\.ntp\.org$`)
	// directives that bring in a time source from somewhere the file does not name
	otherSourceDirectives = map[string]bool{"peer": true, "refclock": true, "sourcedir": true, "confdir": true, "include": true, "local": true,
		"initstepslew": true, "manual": true}
)

// CheckTimeSources reads the chrony configuration at path (a regular file that is not a link, of at most 64 KiB) and judges its time sources.
func CheckTimeSources(path string) TimeSources {
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() { // nothing but a plain file is opened: a device or a pipe can do things when it is
		return TimeSources{State: TimeSourcesNotChecked}
	}
	b, err := readSmall(path, maxChronyConf)
	if err != nil {
		return TimeSources{State: TimeSourcesNotChecked}
	}
	var off []string
	add := func(d string) {
		for _, o := range off {
			if o == d {
				return
			}
		}
		if len(off) < maxOffending {
			off = append(off, d)
		}
	}
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.ContainsAny(f[0][:1], "#!;%") {
			continue
		}
		d := strings.ToLower(f[0])
		switch {
		case d == "server":
			if len(f) >= 2 && strings.TrimSuffix(strings.ToLower(f[1]), ".") == requiredGoogle {
				found = true
			} else {
				add("server")
			}
		case d == "pool":
			if len(f) >= 2 && requiredPool.MatchString(strings.TrimSuffix(strings.ToLower(f[1]), ".")) {
				found = true
			} else {
				add("pool")
			}
		case otherSourceDirectives[d]:
			add(d)
		}
	}
	switch {
	case len(off) > 0:
		return TimeSources{State: TimeSourcesUnexpected, Offending: off}
	case !found:
		return TimeSources{State: TimeSourcesMissing}
	}
	return TimeSources{State: TimeSourcesOK}
}

// PublishedTimeSources is the check as the status shows it.
type PublishedTimeSources struct {
	State     string   `json:"state"`
	Offending []string `json:"offending,omitempty"`
}

// PublishedTimeSourcesOf is the check as the status carries it: only for a license that depends on the clock (a term license, or a perpetual one in
// build_grace: see ClockFor), and only when something is wrong.
func PublishedTimeSourcesOf(st Status, ts TimeSources) *PublishedTimeSources {
	if ClockFor(st, ClockReport{}).Exempt || ts.State == TimeSourcesOK || ts.State == "" {
		return nil
	}
	return &PublishedTimeSources{State: ts.State, Offending: append([]string(nil), ts.Offending...)}
}

// TimeSourcesNotice is what to tell an operator about the time sources; empty when there is nothing to say.
func TimeSourcesNotice(c *PublishedTimeSources) string {
	if c == nil {
		return ""
	}
	req := "A subscription license requires time from " + requiredGoogle + " and the Red Hat zone of the NTP Pool (0 to 3.rhel.pool.ntp.org) only, with no other source."
	switch c.State {
	case TimeSourcesUnexpected:
		return "the time configuration of this host names a source that is not allowed or a way to get one (" + strings.Join(c.Offending, ", ") + "). " + req
	case TimeSourcesMissing:
		return "the time configuration of this host has no time source of the two required. " + req
	case TimeSourcesNotChecked:
		return "the time sources of this host cannot be checked (there is no readable chrony configuration). " + req
	}
	return ""
}
