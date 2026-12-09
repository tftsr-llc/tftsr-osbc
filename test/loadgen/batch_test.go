// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestIOFlag(t *testing.T) {
	cfg, _, err := parseFlags(goodArgs, &strings.Builder{})
	if err != nil || cfg.IO != "auto" {
		t.Fatalf("%v %q", err, cfg.IO)
	}
	for _, v := range []string{"batch", "socket"} {
		cfg, _, err := parseFlags(append(append([]string{}, goodArgs...), "-io", v), &strings.Builder{})
		if err != nil || cfg.IO != v {
			t.Fatalf("%v %q", err, cfg.IO)
		}
	}
	if _, _, err := parseFlags(append(append([]string{}, goodArgs...), "-io", "fast"), &strings.Builder{}); err == nil {
		t.Error("unknown -io accepted")
	}
}

// Whatever the host allows, the report says how the audio was carried, and asking for batching where it cannot be had
// is not quietly something else.
func TestIOChoice(t *testing.T) {
	probe, probeErr := openBatch(loop, 1)
	if probeErr == nil {
		probe.close()
	}
	run := func(io string) (int, string, string) {
		trunk, caller := strconv.Itoa(int(freePort(t))), strconv.Itoa(int(freePort(t)))
		var out, errOut strings.Builder
		code := realMain(context.Background(), []string{"-sbc", "127.0.0.1:" + trunk, "-local", "127.0.0.1", "-trunk-port", trunk,
			"-caller-port", caller, "-number", "1555", "-calls", "2", "-cps", "50", "-hold", "200ms", "-t1", "50ms", "-json", "-io", io}, &out, &errOut)
		return code, out.String(), errOut.String()
	}
	used := func(out string) string {
		var r Report
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return r.Generator.IO
	}
	if code, out, _ := run("socket"); code != 0 || used(out) != "socket" {
		t.Errorf("socket: %d %s", code, out)
	}
	code, out, errOut := run("auto")
	switch {
	case probeErr == nil:
		if code != 0 || used(out) != "batch" {
			t.Errorf("auto: %d %s %s", code, out, errOut)
		}
	case code != 0 || used(out) != "socket":
		t.Errorf("auto fallback: %d %s %s", code, out, errOut)
	case runtime.GOOS == "linux" && !strings.Contains(errOut, "CAP_NET_RAW"):
		t.Errorf("the fallback says nothing: %q", errOut)
	}
	if code, _, errOut := run("batch"); (probeErr == nil) != (code == 0) || probeErr != nil && code != 2 {
		t.Errorf("batch: %d %s", code, errOut)
	}
}

// Batched, fewer goroutines mean fuller system calls and fewer wake-ups: as many as the load needs, not one per CPU.
func TestSenderCount(t *testing.T) {
	for _, c := range []struct {
		batched                       bool
		asked, concurrent, cpus, want int
	}{
		{true, 0, 50, 24, 2},
		{true, 0, 1000, 24, 2},
		{true, 0, 4000, 24, 8},
		{true, 0, 6000, 24, 12}, // in the lab 3 senders fell behind here, and 12 to 16 did not
		{true, 0, 7000, 24, 14},
		{true, 0, 10000, 24, 16},
		{true, 0, 100000, 24, 16},
		{true, 0, 6000, 8, 8},
		{true, 0, 10000, 1, 1},
		{false, 0, 100, 24, 8},
		{false, 0, 100, 4, 4},
		{true, 12, 100, 24, 12},
		{false, 3, 100, 24, 3},
	} {
		if got := senderCount(c.batched, c.asked, c.concurrent, c.cpus); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}

// GOMAXPROCS follows a container's CPU quota, which NumCPU does not.
func TestSenderDefaultKeepsWithinGOMAXPROCS(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	if got := senders(true, Config{Concurrent: 10000}); got != 1 {
		t.Errorf("%d senders on one processor", got)
	}
	if got := senders(true, Config{Concurrent: 10000, Senders: 5}); got != 5 {
		t.Errorf("%d senders, asked for 5", got)
	}
}
