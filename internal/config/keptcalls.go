// SPDX-License-Identifier: AGPL-3.0-only

package config

import "fmt"

// WarnKeptCallsMemory: more calls may be up than a restart of the signalling service can bring back.
const WarnKeptCallsMemory = "kept_calls_memory"

const (
	// What a call takes of the shared memory while the service starts, in KB: 30 for the plainest, 73 for one with everything (measured, docs/KEEP-CALLS.md#memory). The
	// difference is divided by the variables each part of the configuration gives a call.
	keptPlain    = 30
	keptTopology = 17
	keptI3       = 10
	keptCDR      = 9
	keptLoST     = 4
	keptSRTP     = 2
	keptSIPREC   = 1
	// keptMost is the number of calls the SBC was measured with: what an unlimited license is taken for.
	keptMost  = 6000
	maxShared = 8192
)

// keptCallKB is what a call of this configuration may take of the shared memory during a start.
func (c Config) keptCallKB() int {
	kb := keptPlain
	for _, p := range []struct {
		on bool
		kb int
	}{{c.TopologyHiding != nil, keptTopology}, {c.I3Logging != nil, keptI3}, {c.CDR != nil, keptCDR}, {c.LoST != nil, keptLoST}, {c.SIPREC != nil, keptSIPREC}, {c.usesSRTP(), keptSRTP}} {
		if p.on {
			kb += p.kb
		}
	}
	return kb
}

func (c Config) usesSRTP() bool {
	for _, t := range c.Trunks {
		if t.MediaSecurity == "required" {
			return true
		}
	}
	return false
}

// KeptCallsWarning says when more calls may be up than a restart of the signalling service brings back, for want of shared memory. licensed is the number of calls of the
// license: 0 when it is not known, below 0 when it is unlimited. The limits of the trunks count when every trunk has one.
func (c Config) KeptCallsWarning(licensed int) []Warning {
	calls, by := licensed, "the license"
	if licensed < 0 {
		calls = keptMost
	}
	caps := 0
	for _, t := range c.Trunks {
		if t.MaxCalls <= 0 {
			caps = 0
			break
		}
		caps += t.MaxCalls
	}
	if caps > 0 && (calls == 0 || caps < calls) {
		calls, by = caps, "the limits of the trunks"
	}
	kb, have := c.keptCallKB(), c.Security.Limits.SharedMemory()
	// a fifth of the memory is for everything else (keepcalls.Plan.fit)
	room := have * 1024 * 4 / 5 / kb
	if calls <= room {
		return nil
	}
	allow := fmt.Sprintf("%s allow%s %d calls", by, map[bool]string{true: "s"}[by == "the license"], calls)
	if licensed < 0 && by == "the license" {
		allow = "the license sets no limit"
	}
	need := (calls*kb*5/4/1024/128 + 1) * 128
	do := fmt.Sprintf("Set security.limits.shared_memory_mb to %d (that is enough for %d calls), or accept that the rest ends at a restart.", need, calls)
	if need > maxShared {
		do = fmt.Sprintf("Set security.limits.shared_memory_mb to %d, the most there is, or lower the limits of the trunks.", maxShared)
		if have >= maxShared {
			do = "Lower the limits of the trunks, or accept that the rest ends at a restart."
		}
	}
	return []Warning{{Code: WarnKeptCallsMemory, Level: LevelWarning,
		Text: fmt.Sprintf("A restart of the signalling service, which nearly every commit needs, brings back about %d calls with the features that are on and a shared memory of %d MB, and %s. Emergency calls come back first; the calls above that number would be lost.", room, have, allow),
		Do:   do}}
}
