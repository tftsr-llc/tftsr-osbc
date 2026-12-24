// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-keepcalls keeps the signalling of the calls that are up over a restart of the signalling service (docs/KEEP-CALLS.md). It runs as the user of the
// signalling service, from the service's own unit:
//
//	restore   before it starts: writes the tables of the calls it reads
//	confirm   when it has started: says that it is up, and empties those tables
//	watch     while it runs: makes a copy of the calls every few seconds, for a kill
//	drain     before it is stopped: waits for a moment without a call that is being set up
//
// None of them keeps the service from starting or stopping.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

const (
	// copyEvery is the least time between two copies: what a kill loses is the calls answered since the last one.
	copyEvery = 5 * time.Second
	// copyShare is the least time between two copies as a multiple of what one took: the listing takes at most a twentieth of the service's control process.
	copyShare = 20
	// confirmWait is how long confirm waits for the service: loading 6000 calls takes some seconds.
	confirmWait = 30 * time.Second
	// roleAge is how old the published role of the node may be.
	roleAge = 30 * time.Second
)

type options struct {
	dir, script, result, drained, now, socket, haStatus string
	stdout, stderr                                      io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o := options{stdout: stdout, stderr: stderr}
	fs := flag.NewFlagSet("osbc-keepcalls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.dir, "dir", keepcalls.StateDir, "the folder of the calls")
	fs.StringVar(&o.script, "script", "/etc/kamailio/kamailio.cfg", "the script the service starts with")
	fs.StringVar(&o.result, "result", keepcalls.ResultFile, "where restore says what it brought back")
	fs.StringVar(&o.drained, "drained", keepcalls.DrainFile, "where drain says what it came to")
	fs.StringVar(&o.now, "now", keepcalls.NowFile, "where watch says how many calls there are")
	fs.StringVar(&o.socket, "socket", strings.TrimPrefix(sigstatus.ControlSocket, "unix:"), "the control socket of the service")
	fs.StringVar(&o.haStatus, "ha-status", "/run/osbc-ha/status.json", "the published role of this node of a pair")
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-keepcalls restore|confirm|watch|drain [flags]")
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return 2
	}
	rpc := binrpc.Socket(o.socket, 10*time.Second) //nolint:contextcheck // it has a time limit of its own
	st := &keepcalls.Store{Dir: o.dir, Now: time.Now}
	var err error
	switch args[0] {
	case "restore":
		err = o.restore(ctx, st)
	case "confirm":
		err = confirm(ctx, st, rpc)
	case "watch":
		o.watch(ctx, st, rpc)
	case "drain":
		err = o.drain(ctx, st, rpc)
	default:
		_, _ = fmt.Fprintln(stderr, "osbc-keepcalls: restore, confirm, watch or drain")
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-keepcalls:", err)
		return 1
	}
	return 0
}

func (o options) restore(ctx context.Context, st *keepcalls.Store) error {
	b, err := os.ReadFile(o.script)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	st.Script = hex.EncodeToString(sum[:])
	plan, err := keepcalls.ReadPlan(string(b))
	if err != nil {
		return err // a script of another release, which reads none of the tables
	}
	if plan.Relay != "" {
		c := &relay.Client{Addr: plan.Relay, TCP: true}
		defer func() { _ = c.Close() }()
		st.Sessions = c.List
	}
	r, err := st.Restore(ctx, plan, plan.Pair && o.role() == "standby")
	if err != nil {
		return err
	}
	if r.Calls+r.LeftOut+r.Ended > 0 || r.Problem != "" {
		_, _ = fmt.Fprintf(o.stdout, "%d calls brought back (from: %s), %d left out, %d ended meanwhile\n", r.Calls, r.From, r.LeftOut, r.Ended)
	}
	if r.Problem != "" {
		_, _ = fmt.Fprintln(o.stderr, "calls were lost:", r.Problem)
	}
	return keepcalls.WriteJSON(o.result, r)
}

// role is the role of this node as its HA service published it; empty when it is not known.
func (o options) role() string {
	fi, err := os.Lstat(filepath.Dir(o.haStatus))
	if err != nil {
		return ""
	}
	own, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	n, _, err := ha.ReadNodeMaxAge(o.haStatus, time.Now(), int(own.Uid), roleAge)
	if err != nil {
		return ""
	}
	return n.Role
}

// confirm waits until the service answers.
func confirm(ctx context.Context, st *keepcalls.Store, rpc binrpc.RPC) error {
	for end := time.Now().Add(confirmWait); ; {
		_, err := rpc("dlg.stats_active")
		if err == nil {
			return st.Confirm()
		}
		if ctx.Err() != nil || time.Now().After(end) || mainEnded() {
			return fmt.Errorf("the signalling service does not answer: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// mainEnded says that the service has ended while its start is being confirmed: systemd gives the commands of the unit its process.
func mainEnded() bool {
	pid, err := strconv.Atoi(os.Getenv("MAINPID"))
	return err == nil && pid > 1 && errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
}

func (o options) watch(ctx context.Context, st *keepcalls.Store, rpc binrpc.RPC) {
	last := ""
	for {
		start := time.Now()
		var plan keepcalls.Plan
		if b, err := os.ReadFile(o.script); err == nil {
			plan, _ = keepcalls.ReadPlan(string(b)) // without one a caller on TLS counts as one that cannot be called back
		}
		n, err := st.Copy(plan, keepcalls.Dump(rpc))
		if err == nil {
			err = keepcalls.WriteJSON(o.now, n)
		}
		if err == nil {
			// it answers, so it is up: for a start whose own confirmation gave up too early
			err = st.Confirm()
		}
		// the service may be down or starting: said once
		now := ""
		if err != nil {
			now = err.Error()
		}
		if now != last {
			if now == "" {
				now = "the calls are copied again"
			}
			_, _ = fmt.Fprintln(o.stderr, now)
			last = ""
			if err != nil {
				last = err.Error()
			}
		}
		t := time.NewTimer(max(copyEvery, copyShare*time.Since(start)))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func (o options) drain(ctx context.Context, st *keepcalls.Store, rpc binrpc.RPC) error {
	// a host that goes down ends every call, and a standby only holds copies of the calls of the other node
	if o.role() == "standby" || hostStops(ctx) {
		return nil
	}
	d, err := st.Drain(ctx, keepcalls.Dump(rpc), keepcalls.Refuse(rpc), time.Sleep)
	if err != nil {
		return fmt.Errorf("the signalling service does not answer, so there is nothing to wait for: %w", err)
	}
	if d.Cut > 0 {
		_, _ = fmt.Fprintf(o.stdout, "the service stops after a wait of %.0f s: %d calls that are being set up are cut, %d of them emergency calls; %d calls are up and are kept\n", d.WaitedSeconds, d.Cut, d.CutUrgent, d.Up)
	} else {
		_, _ = fmt.Fprintf(o.stdout, "the service stops after a wait of %.0f s: no call is being set up; %d calls are up and are kept\n", d.WaitedSeconds, d.Up)
	}
	return keepcalls.WriteJSON(o.drained, d)
}

func hostStops(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "/usr/bin/systemctl", "is-system-running").Output() //nolint:gosec // a fixed program and arguments; it exits 1 for every state but "running"
	return strings.TrimSpace(string(out)) == "stopping"
}
