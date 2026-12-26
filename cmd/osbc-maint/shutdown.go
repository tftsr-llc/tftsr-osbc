// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/shutdown"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The wait before a shutdown or a reboot (internal/shutdown). The console runs "shutdown-wait" before it asks systemd; osbc-quiesce.service runs
// "shutdown-wait -stopping" when the system goes down for whatever else asked for it: the power button, the hypervisor, the upgrade.

// runShutdown is shutdown-wait, shutdown-force and shutdown-abort.
func runShutdown(args []string, stdout, stderr io.Writer, runner sigstatus.Run, h func(root string) *maint.Helper) int {
	fs := flag.NewFlagSet("osbc-maint "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "/", "the directory the state is kept under")
	stopping := false
	if args[0] == "shutdown-wait" {
		fs.BoolVar(&stopping, "stopping", false, "by the unit: wait only when the system is going down")
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return 2
	}
	if args[0] == "shutdown-force" {
		if geteuid() != 0 {
			_, _ = fmt.Fprintln(stderr, "osbc-maint: shutdown-force is run as root")
			return 1
		}
		if err := shutdown.Force(*root, time.Now()); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-maint:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "the shutdown does not wait for the calls that are up")
		return 0
	}
	if args[0] == "shutdown-abort" { // the shutdown that was waited for did not come
		helper := h(*root)
		if err := errors.Join(shutdown.Forget(*root), helper.ShutdownAllow()); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-maint:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "the SBC does what it did before with new calls")
		return 0
	}
	if stopping {
		// systemctl ends with a failure for every answer but "running": the answer is what counts
		if out, _ := runner("systemctl", "is-system-running"); strings.TrimSpace(string(out)) != "stopping" {
			return 0
		}
	}
	helper := h(*root)
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(stdout, format+"\n", a...) }
	env := shutdown.Env{
		Root: *root, Now: time.Now, Sleep: time.Sleep, Say: say,
		Node:   func() (bool, ha.NodeStatus) { return haNode(*root) },
		Calls:  func() (int, bool) { return callsUp(runner, helper.RPC) },
		Refuse: helper.ShutdownRefuse, Allow: helper.ShutdownAllow,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE) // a login that is lost does not end the wait
	record := func(detail map[string]string) {
		if !stopping { // the console records its own command
			return
		}
		ev := audit.Event{Actor: "system", Source: "host", Action: "console.shutdown", Target: "host", Result: audit.ResultOK, Detail: detail}
		if err := spool.Write(filepath.Join(*root, spool.Dir), time.Now(), ev); err != nil {
			say("the shutdown is not in the audit log: %v", err)
		}
	}
	limit := shutdown.WaitLimit(*root)
	calls, _ := env.Calls()
	record(map[string]string{"stage": "begin", "calls": strconv.Itoa(calls), "limit_seconds": strconv.Itoa(int(limit / time.Second))})
	res := env.Wait(ctx, limit)
	record(map[string]string{"stage": "end", "outcome": string(res.Outcome), "calls": strconv.Itoa(res.Calls)})
	if stopping {
		// the commands of the console have no order with the shutdown (a force must be startable while it waits): they are ended here
		if _, err := runner("systemctl", "--no-block", "stop", "osbc-console@*.service"); err != nil {
			say("the commands of the console were not ended: %v", err)
		}
	}
	if res.Outcome == shutdown.Aborted && !stopping {
		return 1
	}
	return 0
}

// haNode says whether this host is a node of a pair, and what its HA service says now.
func haNode(root string) (bool, ha.NodeStatus) {
	var node ha.NodeStatus
	if _, err := os.Lstat(filepath.Join(root, maint.PairFile)); err != nil { //nolint:gosec // the root is an argument of the unit and of a test, the name is fixed
		return false, node
	}
	if uid, err := haOwner(); err == nil {
		if st, _, err := ha.ReadNode(filepath.Join(root, "run/osbc-ha/status.json"), time.Now(), uid); err == nil {
			node = st
		}
	}
	return true, node
}

// callsUp asks the signalling service how many calls are up, and says whether the media relay of this host still carries media.
func callsUp(run sigstatus.Run, rpc binrpc.RPC) (int, bool) {
	active := func(unit string) bool {
		out, err := run("systemctl", "show", unit, "-p", "ActiveState")
		s := strings.TrimSpace(string(out))
		return err != nil || s != "ActiveState=inactive" && s != "ActiveState=failed" // what is not known may run
	}
	media := active("rtpengine") && sigstatus.BoundPorts() > 0
	if !active("kamailio") {
		return 0, media
	}
	n, err := sigstatus.CallsLeft(rpc)
	if err != nil {
		return -1, media
	}
	return n, media
}
