// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Percentiles are nearest-rank percentiles in milliseconds.
type Percentiles struct {
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
	P99 float64 `json:"p99_ms"`
}

// RTPReport counts the audio of both directions together.
type RTPReport struct {
	Sent        uint64  `json:"sent"`
	Received    uint64  `json:"received"`
	LostPercent float64 `json:"lost_percent"`
	Foreign     uint64  `json:"foreign"` // not from the far side of the stream it arrived on
	Duplicates  uint64  `json:"duplicates"`
	SendErrors  uint64  `json:"send_errors"`
	// SendErrorCauses says why, by system error. SendRetries counts, by system error, the sends that were tried again
	// at once: they are in Sent or in SendErrors by how that went.
	SendErrorCauses map[string]uint64 `json:"send_error_causes,omitempty"`
	SendRetries     map[string]uint64 `json:"send_retries,omitempty"`
	// AuthFailures arrived but were not authentic SRTP. They are not in Received, and not counted as lost.
	AuthFailures uint64 `json:"auth_failures"`
}

// SRTPReport says what the SBC did with the keys of the answered calls that had SRTP on both legs.
type SRTPReport struct {
	// PassedThrough: each side was given the other's own key, so a relay need not decrypt (RTPEngine then does not).
	PassedThrough int `json:"calls_keys_passed_through"`
	// Rekeyed: the SBC used its own keys in both directions, so it decrypts and encrypts every packet.
	Rekeyed int `json:"calls_rekeyed"`
}

// GeneratorReport says whether the numbers can be believed: a generator that fell behind is not the SBC's fault.
type GeneratorReport struct {
	FellBehind        bool    `json:"fell_behind"`
	LatePackets       uint64  `json:"late_packets"`
	SkippedPackets    uint64  `json:"skipped_packets"`
	MaxSendLagMS      float64 `json:"max_send_lag_ms"`
	MaxCallStartLagMS float64 `json:"max_call_start_lag_ms"`
	// HeldAtCap counts the calls whose start waited because the target of concurrent calls was reached.
	HeldAtCap int `json:"held_at_concurrency_target"`
	// UDPReceiveBufferErrors is what this host's kernel dropped during the run for want of socket buffer; -1 when it cannot be read.
	UDPReceiveBufferErrors int64 `json:"udp_receive_buffer_errors"`
	// IO is how the audio was carried: "batch" or "socket". CaptureDrops are datagrams the batched receiving lost for
	// want of buffer; they are part of UDPReceiveBufferErrors.
	IO           string `json:"io"`
	CaptureDrops uint64 `json:"capture_drops"`
	// CaptureBehind counts streams closed while the batched receiving was too far behind to hand them all their audio:
	// their loss may be this host's, so such a run has FellBehind set.
	CaptureBehind uint64 `json:"streams_closed_before_capture_caught_up"`
}

// Report is the result of a run.
type Report struct {
	Seconds          float64         `json:"seconds"`
	Attempted        int             `json:"attempted"`
	Answered         int             `json:"answered"`
	Failed           int             `json:"failed"` // calls, each counted once
	FailuresByStatus map[string]int  `json:"failures_by_status"`
	Timeouts         int             `json:"timeouts"`
	LocalErrors      int             `json:"local_errors"`
	NoACK            int             `json:"answers_never_acknowledged"`
	DroppedByFarEnd  int             `json:"ended_by_far_end"`
	Aborted          int             `json:"aborted_by_operator"`
	BYEsFailed       int             `json:"byes_failed"`
	SRTPRefused      int             `json:"srtp_answers_unusable"` // calls answered without the SRTP that was offered
	SRTP             *SRTPReport     `json:"srtp,omitempty"`        // nil without -srtp
	Setup            Percentiles     `json:"setup"`
	PeakConcurrent   int             `json:"peak_concurrent"`
	RTP              RTPReport       `json:"rtp"`
	SilentStreams    int             `json:"silent_streams"`
	Retransmissions  int             `json:"sip_retransmissions_sent"`
	Unexpected       map[string]int  `json:"unexpected"`
	Generator        GeneratorReport `json:"generator"`
}

// OK is what the exit status says: calls were made, none failed, no stream was silent and all SRTP was authentic.
func (r *Report) OK() bool {
	return r.Attempted > 0 && r.Failed == 0 && r.NoACK == 0 && r.SilentStreams == 0 && r.RTP.AuthFailures == 0
}

func percentiles(d []time.Duration) Percentiles {
	if len(d) == 0 {
		return Percentiles{}
	}
	s := slices.Sorted(slices.Values(d))
	at := func(p float64) float64 {
		return milliseconds(s[max(int(math.Ceil(p*float64(len(s))/100))-1, 0)])
	}
	return Percentiles{P50: at(50), P95: at(95), P99: at(99)}
}

func milliseconds(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func counts[N int | uint64](m map[string]N) string {
	if len(m) == 0 {
		return "none"
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, fmt.Sprintf("%s: %d", k, m[k]))
	}
	return strings.Join(out, ", ")
}

// WriteText writes the report for a person.
func (r *Report) WriteText(w io.Writer) {
	p := func(label, format string, args ...any) {
		_, _ = fmt.Fprintf(w, "%-22s "+format+"\n", append([]any{label}, args...)...)
	}
	p("run time", "%.1f s", r.Seconds)
	p("calls attempted", "%d", r.Attempted)
	p("calls answered", "%d", r.Answered)
	p("calls failed", "%d", r.Failed)
	p("  by SIP status", "%s", counts(r.FailuresByStatus))
	p("  timeouts", "%d", r.Timeouts)
	p("  generator errors", "%d", r.LocalErrors)
	p("  ended by far end", "%d", r.DroppedByFarEnd)
	p("  BYE failed", "%d", r.BYEsFailed)
	p("  SRTP answer unusable", "%d", r.SRTPRefused)
	p("answers never ACKed", "%d", r.NoACK)
	p("aborted by operator", "%d", r.Aborted)
	p("setup time", "p50 %.1f ms, p95 %.1f ms, p99 %.1f ms", r.Setup.P50, r.Setup.P95, r.Setup.P99)
	p("peak concurrent calls", "%d", r.PeakConcurrent)
	p("RTP packets", "sent %d, received %d, lost %.3f%%", r.RTP.Sent, r.RTP.Received, r.RTP.LostPercent)
	p("  other", "foreign %d, duplicates %d, send errors %d, authentication failures %d", r.RTP.Foreign, r.RTP.Duplicates, r.RTP.SendErrors, r.RTP.AuthFailures)
	if len(r.RTP.SendErrorCauses) > 0 {
		p("  send causes", "%s", counts(r.RTP.SendErrorCauses))
	}
	if len(r.RTP.SendRetries) > 0 {
		p("  sends retried", "%s", counts(r.RTP.SendRetries))
	}
	if r.SRTP != nil {
		p("SRTP keys", "%d calls re-keyed by the SBC, %d passed through", r.SRTP.Rekeyed, r.SRTP.PassedThrough)
	}
	p("one-way audio", "%d streams received nothing", r.SilentStreams)
	p("SIP retransmissions", "%d sent", r.Retransmissions)
	p("unexpected", "%s", counts(r.Unexpected))
	g := r.Generator
	verdict := "kept its schedule"
	if g.FellBehind {
		verdict = "FELL BEHIND: do not blame the SBC for this run's rate or loss"
	}
	p("generator", "%s", verdict)
	p("  send schedule", "late %d, skipped %d, worst %.1f ms; call starts worst %.1f ms late", g.LatePackets, g.SkippedPackets, g.MaxSendLagMS, g.MaxCallStartLagMS)
	p("  held at target", "%d call starts", g.HeldAtCap)
	drops := "not available"
	if g.UDPReceiveBufferErrors >= 0 {
		drops = strconv.FormatInt(g.UDPReceiveBufferErrors, 10)
	}
	p("  receive buffer errors", "%s (this host's kernel)", drops)
	p("  audio I/O", "%s, capture drops %d, streams closed before the capture caught up %d", g.IO, g.CaptureDrops, g.CaptureBehind)
}

// udpRcvbufErrors reads the Udp RcvbufErrors counter out of the text of /proc/net/snmp.
func udpRcvbufErrors(snmp string) (int64, bool) {
	var names []string
	for _, l := range strings.Split(snmp, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != "Udp:" {
			continue
		}
		if names == nil {
			names = f
			continue
		}
		if i := slices.Index(names, "RcvbufErrors"); i > 0 && i < len(f) {
			n, err := strconv.ParseInt(f[i], 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}
