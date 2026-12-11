// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// A short load check of the LoST path (docs/LOST.md, "Load check"): the signalling service's lost workers, the sidecar and a fake LoST server that answers
// after a latency (never the lab's simulator, and not run on the hardware: it runs in the test container). Every call has a location of its own, so the cache
// holds none; the trunks refuse each call at once, so none is held: the load is the call setup path. It takes a few minutes, so it runs only with OSBC_LOST_LOAD=1:
//
//	OSBC_LOST_LOAD=1 go test -count=1 -tags integration -run TestLoSTLoad -v ./internal/render
//
// The first line of each result is what the call generator saw, the second is the CPU the processes used (percent of one core) and the counters.

// loadCPU is the CPU time (ticks) of the processes of the container by name, from /proc.
func (s *sbc) loadCPU() map[string]int64 {
	s.t.Helper()
	out, err := s.exec("sh", "-c", "cat /proc/[0-9]*/stat 2>/dev/null")
	if err != nil {
		s.t.Fatalf("reading /proc: %v", err)
	}
	re := regexp.MustCompile(`^\d+ \(([^)]*)\) \S (?:\S+ ){10}(\d+) (\d+)`)
	m := map[string]int64{}
	for _, l := range strings.Split(out, "\n") {
		if g := re.FindStringSubmatch(l); g != nil {
			u, _ := strconv.ParseInt(g[2], 10, 64)
			k, _ := strconv.ParseInt(g[3], 10, 64)
			m[g[1]] += u + k
		}
	}
	return m
}

func TestLoSTLoad(t *testing.T) {
	if os.Getenv("OSBC_LOST_LOAD") != "1" {
		t.Skip("the LoST load check runs only with OSBC_LOST_LOAD=1")
	}
	const seconds = 12
	for _, c := range []struct{ workers, timeout, latency, rate int }{
		{16, 0, 1500, 33},     // the shipped defaults (16 workers, 800 ms a server) against an ECRF that takes 1.5 s: every call times out
		{16, 1500, 1200, 33},  // the longest wait the sidecar allows, an ECRF within it, default workers
		{64, 1500, 1200, 33},  // the most workers, 33 calls a second (6000 calls of 3 minutes each)
		{64, 1500, 1200, 100}, // and a surge: 6000 calls set up within a minute
		{64, 1500, 1500, 33},  // an ECRF that takes the whole wait
	} {
		name := fmt.Sprintf("workers=%d,timeout_ms=%d,ecrf_ms=%d,cps=%d", c.workers, c.timeout, c.latency, c.rate)
		t.Run(name, func(t *testing.T) {
			s := newSBC(t)
			s.noLabCapture = true // a load test: the lab receiver does not get its messages
			ent := nenaLicense()
			ent.Features = append(ent.Features, license.FeatureLoST)
			s.ent = &ent
			s.boot(func(cfg *config.Config) {
				lostLive(c.workers)(cfg)
				cfg.LoST.TimeoutMS = c.timeout
				cfg.Security.Limits = config.Limits{UnknownInvitePerSec: 1000, TrustedInvitePerSec: 1000, GlobalInvitePerSec: 10000}
				cfg.Emergency.MaxInvitePerSec, cfg.Emergency.MaxPerSourcePerSec = 1000, 1000
			}, nil, nil)
			s.detach("", "LOST_LATENCY_MS="+strconv.Itoa(c.latency)+" /work/siprobe "+s.ip+" lost-server")
			s.detach("osbc-lost", "/usr/sbin/osbc-lost run -config /work/osbc-lost.json")
			s.waitPort("127.0.0.1", 8095)
			s.waitPort(s.ip, 3100)
			before, t0 := s.loadCPU(), time.Now()
			got := s.probeAsyncFor((seconds+30)*time.Second, fmt.Sprintf("lost-load:%d:%d", c.rate, seconds))()
			after, dt := s.loadCPU(), time.Since(t0).Seconds()
			var cpu []string
			for _, p := range []string{"kamailio", "osbc-lost", "siprobe"} {
				cpu = append(cpu, fmt.Sprintf("%s=%.0f%%", p, float64(after[p]-before[p])/100/dt*100))
			}
			o := s.lostOutcomes()
			t.Logf("%s\ncpu(one core=100%%, over %.0fs incl. the %ds of calls) %s; noworker=%d noanswer=%d; sidecar outcomes routed=%d timeout=%d unreachable=%d unmapped=%d overload=%d",
				got, dt, seconds, strings.Join(cpu, " "), s.stat("lost_default_noworker"), s.stat("lost_default_noanswer"), o["routed"], o["timeout"], o["unreachable"], o["unmapped-uri"], o["overload"])
			if n := number(t, got, "sent"); number(t, got, "reached") != n {
				t.Errorf("LoST never refuses a call: %d sent, %d reached a trunk (%s)", n, number(t, got, "reached"), got)
			}
		})
	}
}
