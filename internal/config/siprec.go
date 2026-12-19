// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"strconv"
)

// SIPREC records calls at recording servers (RFC 7866; a paid, licensed feature). The section being present turns the recording client on. A recording is
// started only by the administration API, never by a message from a peer.
type SIPREC struct {
	// Servers are the recording servers, host:port, in the order they are tried.
	Servers []string `json:"servers"`
	// Mode is "active-standby" (default: the first server that answers) or "parallel" (several at once, Parallel of them).
	Mode string `json:"mode,omitempty"`
	// Parallel is how many servers record a call at once; with mode "parallel" only (2 up to the number of servers).
	Parallel int `json:"parallel,omitempty"`
	// Transport is "udp" (the default and the only one built so far).
	Transport string `json:"transport,omitempty"`
	// TimeoutSeconds is how long to wait for a server's answer (default 8, at most 30).
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

// SIPREC defaults and bounds.
const (
	MaxSIPRECServers     = 8
	DefaultSIPRECTimeout = 8
	MaxSIPRECTimeout     = 30
	// SIPRECStartBudgetSeconds is the longest a request to record a call waits: the servers are tried one after another, so the number of servers times the wait
	// is held to it (the management API's own limit on a request is 60 s).
	SIPRECStartBudgetSeconds = 45
	SIPRECActiveStandby      = "active-standby"
	SIPRECParallel           = "parallel"
)

// The addresses of the recording service and its helper. They are fixed: the units and the firewall rules name them.
const (
	SIPRECControl      = "127.0.0.1:8098"
	SIPRECLookupSocket = "/run/osbc-dialog/lookup.sock"
	SIPRECStatusFile   = "/run/osbc-siprec/status.json"
)

// ModeOrDefault is the mode, applying the default.
func (s SIPREC) ModeOrDefault() string { return orDefaultString(s.Mode, SIPRECActiveStandby) }

// WaitSeconds is the wait for an answer, applying the default.
func (s SIPREC) WaitSeconds() int { return orDefault(s.TimeoutSeconds, DefaultSIPRECTimeout) }

func orDefaultString(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func (c Config) validateSIPREC() error {
	if c.SIPREC == nil {
		for _, t := range c.Trunks {
			if t.Record {
				return bad("trunk %q: record needs the siprec section", t.Name)
			}
		}
		for _, r := range c.Routing {
			if r.Record {
				return bad("routing rule %q: record needs the siprec section", r.Name)
			}
		}
		return nil
	}
	return c.SIPREC.Check()
}

// Check validates the section.
func (s SIPREC) Check() error {
	if len(s.Servers) == 0 || len(s.Servers) > MaxSIPRECServers {
		return bad("siprec: 1 to %d servers are needed, there are %d", MaxSIPRECServers, len(s.Servers))
	}
	seen := map[string]bool{}
	for _, srv := range s.Servers {
		host, port, err := net.SplitHostPort(srv)
		if err != nil {
			return bad("siprec: server %q is not host:port", srv)
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return bad("siprec: server %q has a port that is not 1 to 65535", srv)
		}
		if !validHost(host, false) {
			return bad("siprec: server %q has a host that is not a name or an address", srv)
		}
		if seen[srv] {
			return bad("siprec: server %q is listed twice", srv)
		}
		seen[srv] = true
	}
	switch s.ModeOrDefault() {
	case SIPRECActiveStandby:
		if s.Parallel != 0 {
			return bad("siprec: parallel is for mode %q only", SIPRECParallel)
		}
	case SIPRECParallel:
		if s.Parallel < 2 || s.Parallel > len(s.Servers) {
			return bad("siprec: parallel is 2 up to the number of servers (%d), it is %d", len(s.Servers), s.Parallel)
		}
	default:
		return bad("siprec: mode %q is not %q or %q", s.Mode, SIPRECActiveStandby, SIPRECParallel)
	}
	if s.Transport != "" && s.Transport != "udp" {
		return bad("siprec: transport %q is not built yet (udp only)", s.Transport)
	}
	if s.TimeoutSeconds < 0 || s.TimeoutSeconds > MaxSIPRECTimeout {
		return bad("siprec: the timeout is 1 to %d seconds", MaxSIPRECTimeout)
	}
	if total := len(s.Servers) * s.WaitSeconds(); total > SIPRECStartBudgetSeconds {
		return bad("siprec: %d servers waiting %d seconds each come to %d seconds: the most a request to record a call may take is %d", len(s.Servers), s.WaitSeconds(), total, SIPRECStartBudgetSeconds)
	}
	return nil
}
