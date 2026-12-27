// SPDX-License-Identifier: AGPL-3.0-only

// Command reaptool runs the relay reaper once against a real relay with a clock moved forward and a list of call IDs that have a dialog: the test tool
// of internal/render/reaper_integration_test.go and release_session_integration_test.go. (The real reaper's idle time is at least five minutes; here the clock is moved instead of waiting.)
//
//	reaptool -ng 127.0.0.1:22222 -dialogs id1,id2 -shift 2h
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

func main() {
	ng := flag.String("ng", "127.0.0.1:22222", "the relay")
	dialogs := flag.String("dialogs", "", "call IDs that have a dialog, comma separated")
	shift := flag.Duration("shift", 2*time.Hour, "how far the clock is moved forward")
	idle := flag.Duration("idle", time.Hour, "the idle time")
	up := flag.Duration("up", 100*time.Hour, "how long the signalling service has run (only a session made since can be released)")
	ports := flag.Bool("ports", false, "print the use of the relay's ports (from the kernel's tables and the relay's configuration) instead")
	held := flag.String("held-out", "", "publish the sessions that stay to this file, as osbc-reaper does (the time is this host's, not the moved one)")
	left := flag.Bool("leftovers", false, "print the sessions without a dialog that carry audio (relay.CountLeftovers) at the moved time instead")
	flag.Parse()
	if *ports {
		lo, hi, err := relay.PortRange("/etc/rtpengine/rtpengine.conf")
		var u relay.Usage
		if err == nil {
			u, err = relay.PortsInUse([]string{"/proc/net/udp", "/proc/net/udp6"}, lo, hi)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("{\"used\":%d,\"total\":%d}\n", u.Used, u.Total)
		return
	}
	known := map[string]bool{}
	for _, id := range strings.Split(*dialogs, ",") {
		if id != "" {
			known[id] = true
		}
	}
	if *left {
		b, _ := json.Marshal(relay.CountLeftovers(context.Background(), &relay.Client{Addr: *ng, TCP: true},
			func(context.Context) (map[string]bool, error) { return known, nil }, time.Now().Add(*shift)))
		fmt.Println(string(b))
		return
	}
	res, err := relay.Reap(context.Background(), relay.Options{
		Relay:      &relay.Client{Addr: *ng, TCP: true},
		Dialogs:    func(context.Context) (map[string]bool, error) { return known, nil },
		Now:        func() time.Time { return time.Now().Add(*shift) },
		Idle:       *idle,
		MaxDeletes: 100,
		Since:      time.Now().Add(-*up),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *held != "" {
		if err := relay.PublishHeld(*held, relay.HeldList{Time: time.Now(), NotJudged: res.Skipped, Sessions: res.Held}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	b, _ := json.Marshal(res)
	fmt.Println(string(b))
}
