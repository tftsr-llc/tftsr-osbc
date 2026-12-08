// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPercentiles(t *testing.T) {
	var d []time.Duration
	for i := 100; i >= 1; i-- {
		d = append(d, time.Duration(i)*time.Millisecond)
	}
	if got := percentiles(d); got != (Percentiles{P50: 50, P95: 95, P99: 99}) {
		t.Errorf("%+v", got)
	}
	if got := percentiles([]time.Duration{7 * time.Millisecond}); got != (Percentiles{P50: 7, P95: 7, P99: 7}) {
		t.Errorf("%+v", got)
	}
	if got := percentiles(nil); got != (Percentiles{}) {
		t.Errorf("%+v", got)
	}
}

func TestReportOK(t *testing.T) {
	for name, c := range map[string]struct {
		r    Report
		want bool
	}{
		"clean":          {Report{Attempted: 1, Answered: 1}, true},
		"nothing tested": {Report{}, false},
		"failed":         {Report{Attempted: 1, Failed: 1}, false},
		"one way":        {Report{Attempted: 1, SilentStreams: 1}, false},
	} {
		if c.r.OK() != c.want {
			t.Errorf("%s: %v", name, c.r.OK())
		}
	}
}

func TestReportRendering(t *testing.T) {
	r := &Report{Attempted: 12, Answered: 10, Failed: 2, FailuresByStatus: map[string]int{"503": 1, "486": 1}, PeakConcurrent: 9,
		RTP: RTPReport{Sent: 1000, Received: 990, LostPercent: 1}, SilentStreams: 3, Unexpected: map[string]int{},
		Generator: GeneratorReport{FellBehind: true, LatePackets: 4, UDPReceiveBufferErrors: 5}}
	var b strings.Builder
	r.WriteText(&b)
	for _, want := range []string{"attempted", "12", "486: 1, 503: 1", "peak concurrent", "lost 1.000%", "one-way", "FELL BEHIND", "receive buffer errors"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, b.String())
		}
	}
	j, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"attempted":12`, `"failures_by_status":{"486":1,"503":1}`, `"silent_streams":3`, `"fell_behind":true`, `"lost_percent":1`, `"p99_ms"`, `"byes_failed"`, `"peak_concurrent":9`} {
		if !strings.Contains(string(j), want) {
			t.Errorf("json lacks %s: %s", want, j)
		}
	}
}

func TestUDPReceiveBufferErrors(t *testing.T) {
	in := "Ip: Forwarding\nIp: 1\nUdp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\nUdp: 10 1 7 12 7 0\nUdpLite: InDatagrams RcvbufErrors\nUdpLite: 0 99\n"
	if got, ok := udpRcvbufErrors(in); !ok || got != 7 {
		t.Errorf("%d %v", got, ok)
	}
	if _, ok := udpRcvbufErrors("nothing"); ok {
		t.Error("parsed nothing")
	}
}
