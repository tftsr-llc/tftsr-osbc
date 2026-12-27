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
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/shutdown"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The wait before a shutdown or a reboot (internal/shutdown). The console runs "shutdown-wait" before it asks systemd; osbc-quiesce.service runs
// "shutdown-wait -stopping" when the system goes down for whatever else asked for it: the power button, the hypervisor, the upgrade.

// cancelPatience is how long shutdown-cancel waits for the wait to say that it has ended.
var cancelPatience = 30 * time.Second

// cancelWait cancels the wait that runs and reports what came of it.
func cancelWait(root string) error {
	asked := time.Now()
	if err := shutdown.Cancel(root, asked); err != nil {
		return err
	}
	for {
		r, ok := shutdown.ResultSince(root, asked)
		switch {
		case ok && r.Outcome != shutdown.Cancelled:
			return fmt.Errorf("too late: the wait had ended (%s), and the shutdown goes on", r.Outcome)
		case ok && shutdown.Refusing(root):
			return errors.New("the wait is cancelled, but new calls may still be refused (maintenance resume takes them again)")
		case ok:
			return nil
		case time.Since(asked) >= cancelPatience:
			return errors.New("the wait has not answered: see show status, and maintenance resume takes new calls again")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// runShutdown is shutdown-wait, shutdown-force, shutdown-abort, shutdown-cancel and shutdown-tidy.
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
	// systemctl ends with a failure for every answer but "running": the answer is what counts
	system := func() string {
		out, _ := runner("systemctl", "is-system-running")
		return strings.TrimSpace(string(out))
	}
	runs := func() bool { s := system(); return s == "running" || s == "degraded" }
	if args[0] == "shutdown-cancel" || args[0] == "shutdown-tidy" {
		if geteuid() != 0 {
			_, _ = fmt.Fprintln(stderr, "osbc-maint: "+args[0]+" is run as root")
			return 1
		}
	}
	if args[0] == "shutdown-cancel" {
		switch _, waiting := shutdown.ReadStatus(*root, time.Now()); {
		case system() == "stopping":
			_, _ = fmt.Fprintln(stderr, "osbc-maint: the system is going down, which cannot be cancelled (maintenance resume takes new calls until it does)")
		case !waiting:
			_, _ = fmt.Fprintln(stderr, "osbc-maint: no shutdown is waiting: there is nothing to cancel")
		default:
			if err := cancelWait(*root); err != nil {
				_, _ = fmt.Fprintln(stderr, "osbc-maint:", err)
				return 1
			}
			_, _ = fmt.Fprintln(stdout, "the wait is cancelled: nothing is restarted or powered off, and new calls are taken as before")
			return 0
		}
		return 1
	}
	if args[0] == "shutdown-tidy" {
		if !runs() {
			return 0
		}
		done, err := shutdown.Env{Root: *root, Now: time.Now, Allow: h(*root).ShutdownAllow}.Tidy()
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-maint:", err)
			return 1
		}
		if done {
			_, _ = fmt.Fprintln(stdout, "osbc-maint: calls were refused for a shutdown that did not come: they are taken again")
		}
		return 0
	}
	if args[0] == "shutdown-abort" { // the shutdown that was waited for did not come
		// systemd refuses another shutdown while one is under way: that one comes, and the node must not take calls on the way down
		if system() == "stopping" {
			_, _ = fmt.Fprintln(stdout, "the system is going down already: nothing is taken back")
			return 0
		}
		if err := (shutdown.Env{Root: *root, Now: time.Now, Allow: h(*root).ShutdownAllow}).TakeBack(); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-maint:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "the SBC does what it did before with new calls")
		return 0
	}
	// the wait is left out only when systemd says that the system runs on: no answer is not that
	if stopping && runs() {
		return 0
	}
	helper := h(*root)
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(stdout, format+"\n", a...) }
	env := shutdown.Env{
		Root: *root, Stopping: stopping, Now: time.Now, Sleep: time.Sleep, Say: say,
		Node:  func() (bool, ha.NodeStatus) { return haNode(*root) },
		Calls: func() int { return callsUp(runner, helper.RPC) },
		Leftovers: func() relay.Leftovers {
			l, err := helper.Leftovers()
			if err != nil {
				return relay.Leftovers{Sessions: -1}
			}
			return l
		},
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
	calls := env.Calls()
	record(map[string]string{"stage": "begin", "calls": strconv.Itoa(calls), "limit_seconds": strconv.Itoa(int(limit / time.Second))})
	res := env.Wait(ctx, limit)
	record(map[string]string{"stage": "end", "outcome": string(res.Outcome), "calls": strconv.Itoa(res.Calls)})
	if stopping {
		// the commands of the console have no order with the shutdown (a force must be startable while it waits): they are ended here
		if _, err := runner("systemctl", "--no-block", "stop", "osbc-console@*.service"); err != nil {
			say("the commands of the console were not ended: %v", err)
		}
	}
	if (res.Outcome == shutdown.Aborted || res.Outcome == shutdown.Cancelled) && !stopping {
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

// callsUp asks the signalling service how many calls are up (-1: not known). One that does not run holds none: what the media relay still carries is
// asked of it (Env.Leftovers).
func callsUp(run sigstatus.Run, rpc binrpc.RPC) int {
	out, err := run("systemctl", "show", "kamailio", "-p", "ActiveState")
	if state := strings.TrimSpace(string(out)); err == nil && (state == "ActiveState=inactive" || state == "ActiveState=failed") {
		return 0
	}
	n, err := sigstatus.CallsLeft(rpc)
	if err != nil {
		return -1
	}
	return n
}
