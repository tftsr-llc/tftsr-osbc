// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

var goodArgs = []string{"-sbc", "192.0.2.10", "-local", "192.0.2.20", "-number", "+15551234567", "-calls", "10"}

func TestFlags(t *testing.T) {
	cfg, asJSON, err := parseFlags(goodArgs, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SBC.String() != "192.0.2.10:5060" || cfg.LocalIP.String() != "192.0.2.20" || cfg.CallerPort != 5070 || cfg.TrunkPort != 5080 ||
		cfg.Number != "+15551234567" || cfg.Calls != 10 || !cfg.Media || asJSON || cfg.CPS <= 0 || cfg.Concurrent <= 0 || cfg.Hold <= 0 || cfg.Senders != 0 || cfg.Drain <= 0 {
		t.Fatalf("%+v", cfg)
	}
	cfg, asJSON, err = parseFlags(append(goodArgs, "-sbc", "[2001:db8::1]:5062", "-local", "2001:db8::2", "-media=false", "-json",
		"-cps", "135", "-concurrent", "6000", "-hold", "45s", "-jitter", "10s", "-duration", "5m", "-sbc-also", "2001:db8::3, 2001:db8::4"), &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SBC.String() != "[2001:db8::1]:5062" || cfg.Media || !asJSON || cfg.CPS != 135 || cfg.Concurrent != 6000 || cfg.Jitter != 10*time.Second ||
		cfg.Duration != 5*time.Minute || len(cfg.AlsoFrom) != 2 {
		t.Fatalf("%+v", cfg)
	}
}

func TestBadFlagsAreRefused(t *testing.T) {
	for name, extra := range map[string][]string{
		"sbc by name":       {"-sbc", "sbc.example.com"},
		"no local":          {"-local", ""},
		"local unspecified": {"-local", "0.0.0.0"},
		"families differ":   {"-local", "2001:db8::2"},
		"header injection":  {"-number", "1555\r\nRoute: <sip:x>"},
		"empty number":      {"-number", ""},
		"zero rate":         {"-cps", "0"},
		"absurd rate":       {"-cps", "1e12"},
		"nan rate":          {"-cps", "NaN"},
		"no target":         {"-concurrent", "0"},
		"huge target":       {"-concurrent", "1000000000"},
		"no hold":           {"-hold", "0s"},
		"jitter over hold":  {"-hold", "1s", "-jitter", "2s"},
		"no end":            {"-calls", "0"},
		"bad port":          {"-caller-port", "70000"},
		"same ports":        {"-caller-port", "5080"},
		"bad also":          {"-sbc-also", "x"},
		"stray argument":    {"extra"},
	} {
		if cfg, _, err := parseFlags(append(append([]string{}, goodArgs...), extra...), &strings.Builder{}); err == nil {
			t.Errorf("%s accepted: %+v", name, cfg)
		}
	}
}

func TestPlanNotes(t *testing.T) {
	c := Config{CPS: 135, Concurrent: 6000, Hold: 45 * time.Second, Media: true}
	got := strings.Join(planNotes(c), "\n")
	if !strings.Contains(got, "1 GbE") || strings.Contains(got, "never reached") {
		t.Errorf("%q", got)
	}
	c = Config{CPS: 10, Concurrent: 6000, Hold: 45 * time.Second}
	if got := strings.Join(planNotes(c), "\n"); !strings.Contains(got, "never reached") || strings.Contains(got, "GbE") {
		t.Errorf("%q", got)
	}
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

func TestExitStatusAndJSON(t *testing.T) {
	trunk, caller := strconv.Itoa(int(freePort(t))), strconv.Itoa(int(freePort(t)))
	args := []string{"-sbc", "127.0.0.1:" + trunk, "-local", "127.0.0.1", "-trunk-port", trunk, "-caller-port", caller,
		"-number", "1555", "-calls", "3", "-cps", "50", "-hold", "200ms", "-t1", "50ms", "-json"}
	var out, errOut strings.Builder
	if code := realMain(context.Background(), args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s %s", code, out.String(), errOut.String())
	}
	var r Report
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil || r.Answered != 3 {
		t.Fatalf("%v: %s", err, out.String())
	}

	// nothing listens where the SBC should be
	out.Reset()
	args[1] = "127.0.0.1:" + strconv.Itoa(int(freePort(t)))
	if code := realMain(context.Background(), append(args, "-t1", "5ms", "-json=false"), &out, &errOut); code != 1 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "calls failed") {
		t.Errorf("text report: %s", out.String())
	}
	if code := realMain(context.Background(), []string{"-nonsense"}, &out, &errOut); code != 2 {
		t.Errorf("usage error exit %d", code)
	}
}
