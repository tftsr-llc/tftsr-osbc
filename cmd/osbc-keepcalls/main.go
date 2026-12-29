// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-keepcalls keeps the signalling of the calls that are up over a restart of the signalling service (docs/KEEP-CALLS.md). It runs as the user of the
// signalling service, from the service's own unit:
//
//	restore   before it starts: writes the tables of the calls it reads
//	confirm   when it has started: says that it is up, and empties those tables
//	watch     while it runs: makes a copy of the calls every few seconds, for a kill
//	drain     before it is stopped: waits for a moment without a call that is being set up
//	guard     before a change of the configuration restarts it: waits while a 911 call rings, and says whether one still does
//	ended     when it has ended: notes the time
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
	"slices"
	"strconv"
	"strings"
	"sync"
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
	// relayWait is how long a start waits for the media relay, retryWait for one that has just ended by itself (systemd starts it again after 3 s), and relayAnswer how long for
	// each of its two answers at most: in all less than 20 s.
	relayWait   = 14 * time.Second
	retryWait   = 6 * time.Second
	relayAnswer = 2 * time.Second
	// settleWait is how long confirm goes on asking a relay that still comes, or gives no answer, before it leaves that to watch: the unit counts as started only afterwards.
	settleWait, settleEvery = 10 * time.Second, time.Second
	// roleAge is how old the published role of the node may be.
	roleAge = 30 * time.Second
)

type options struct {
	dir, empty, script, result, drained, now, socket, haStatus, guard string
	settleCalls                                                       bool
	stdout, stderr                                                    io.Writer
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
	fs.StringVar(&o.empty, "empty", keepcalls.EmptyDir, "a set of tables without a call")
	fs.StringVar(&o.script, "script", "/etc/kamailio/kamailio.cfg", "the script the service starts with")
	fs.StringVar(&o.result, "result", keepcalls.ResultFile, "where restore says what it brought back")
	fs.StringVar(&o.drained, "drained", keepcalls.DrainFile, "where drain says what it came to")
	fs.StringVar(&o.guard, "guard", keepcalls.GuardFile, "where guard says what it found")
	fs.BoolVar(&o.settleCalls, "settle", false, "guard: the last look before the restart, which waits for every call that rings")
	fs.StringVar(&o.now, "now", keepcalls.NowFile, "where watch says how many calls there are")
	fs.StringVar(&o.socket, "socket", strings.TrimPrefix(sigstatus.ControlSocket, "unix:"), "the control socket of the service")
	fs.StringVar(&o.haStatus, "ha-status", "/run/osbc-ha/status.json", "the published role of this node of a pair")
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-keepcalls restore|confirm|watch|drain|guard|ended [flags]")
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return 2
	}
	rpc := binrpc.Socket(o.socket, 10*time.Second) //nolint:contextcheck // it has a time limit of its own
	st := &keepcalls.Store{Dir: o.dir, Empty: o.empty, Now: time.Now, Up: uptime}
	var err error
	switch args[0] {
	case "restore":
		err = o.restore(ctx, st)
	case "confirm":
		err = o.confirm(ctx, st, rpc)
	case "watch":
		o.watch(ctx, st, rpc)
	case "drain":
		err = o.drain(ctx, st, rpc)
	case "guard":
		err = o.look(ctx, st, rpc)
	case "ended":
		err = st.Ended()
	default:
		_, _ = fmt.Fprintln(stderr, "osbc-keepcalls: restore, confirm, watch, drain, guard or ended")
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
	defer sessions(st, plan, sync.OnceValue(func() relayIs { return waitForRelay(ctx) }))() // asked for, and waited for, only when there are calls with audio
	r, err := st.Restore(ctx, plan, plan.Pair && o.role() == "standby")
	if err != nil {
		_, _ = fmt.Fprintln(o.stderr, "osbc-keepcalls: the tables could not be written, not even empty ones:", err)
	}
	if r.Calls+r.LeftOut+r.Ended > 0 || r.Problem != "" {
		_, _ = fmt.Fprintf(o.stdout, "%d calls brought back (from: %s), %d left out, %d ended meanwhile\n", r.Calls, r.From, r.LeftOut, r.Ended)
	}
	if r.Problem != "" {
		_, _ = fmt.Fprintf(o.stderr, "%s were lost: %s\n", keepcalls.Lost(r.LeftOut, r.Unknown), r.Problem)
	}
	if r.Silent > 0 {
		_, _ = fmt.Fprintf(o.stderr, "%d calls go on without audio: the media relay does not hold their sessions\n", r.Silent)
	}
	var before keepcalls.Result
	if keepcalls.ReadJSON(o.result, &before) == nil {
		r.Carry(before) // a service that keeps ending is started again at once: what the start before lost is still said
	}
	return keepcalls.WriteJSON(o.result, r)
}

// relayUnit runs systemctl for what it says of the unit of the media relay (another program in a test).
var relayUnit = func(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "rtpengine.service", "-p", "LoadState,ActiveState,SubState,Job").Output() //nolint:gosec // a fixed program and arguments
	return string(out), err
}

// signallingUnit is relayUnit for the unit of the signalling service.
var signallingUnit = func(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "kamailio.service", "-p", "ActiveState,SubState").Output() //nolint:gosec // a fixed program and arguments
	return string(out), err
}

// notRunning says that the signalling service has no process, so it has no call: it is stopped, it has failed, or systemd waits to start it again. Anything else,
// and no answer of systemd, is not that.
func notRunning(ctx context.Context) bool {
	out, err := signallingUnit(ctx)
	if err != nil {
		return false
	}
	lines := strings.Split(out, "\n")
	return slices.Contains(lines, "ActiveState=inactive") || slices.Contains(lines, "ActiveState=failed") || slices.Contains(lines, "SubState=auto-restart")
}

// What systemd says of the media relay of this host.
type relayIs int

const (
	relayRuns   relayIs = iota // or systemd does not say
	relayComes                 // it is starting, or stopping for another start
	relayFailed                // systemd tries again in some seconds
	relayGone
)

func relayState(ctx context.Context) relayIs {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := relayUnit(ctx)
	if err != nil {
		return relayRuns
	}
	v := map[string]string{}
	for l := range strings.Lines(out) {
		k, x, _ := strings.Cut(strings.TrimSpace(l), "=")
		v[k] = x
	}
	switch s := v["ActiveState"]; {
	case v["LoadState"] != "loaded":
		return relayRuns
	case s == "activating" && strings.HasPrefix(v["SubState"], "auto-restart"):
		return relayFailed
	case v["Job"] != "" && v["Job"] != "0", s == "deactivating", s == "activating":
		return relayComes
	case s == "active", s == "reloading":
		return relayRuns
	}
	return relayGone
}

// waitForRelay waits until the media relay of this host has started, when it is about to (a boot, a new configuration of the relay), and says what it came to.
// The signalling service starts in any case: without it nobody reaches 911. That is why its unit is not ordered after the one of the relay, whose start can wait for others.
func waitForRelay(ctx context.Context) relayIs {
	for start := time.Now(); ; time.Sleep(200 * time.Millisecond) {
		is, waited := relayState(ctx), time.Since(start)
		switch {
		case is == relayRuns, is == relayGone, waited > relayWait, is == relayFailed && waited > retryWait, ctx.Err() != nil:
			return is
		}
	}
}

// sessions gives the store the media relay of this host to ask, if there is one. is says what systemd says of it.
func sessions(st *keepcalls.Store, p keepcalls.Plan, is func() relayIs) (done func()) {
	st.Sessions, st.RelayUp = nil, nil
	if p.Relay == "" {
		return func() {}
	}
	c := &relay.Client{Addr: p.Relay, TCP: true, Timeout: relayAnswer}
	st.RelayUp = c.Uptime
	st.Sessions = func(ctx context.Context) ([]string, error) {
		switch is() {
		case relayGone:
			return nil, keepcalls.ErrRelayGone
		case relayComes, relayFailed:
			return nil, keepcalls.ErrRelayComing
		}
		return c.List(ctx)
	}
	return func() { _ = c.Close() }
}

// uptime is the time since the host started, also of the time it slept: a clock nobody sets.
func uptime() time.Duration {
	b, err := os.ReadFile("/proc/uptime")
	if err == nil {
		up, _, _ := strings.Cut(string(b), " ")
		if s, err := strconv.ParseFloat(up, 64); err == nil {
			return time.Duration(s * float64(time.Second))
		}
	}
	return time.Duration(time.Now().UnixNano())
}

// role is the role of this node as its HA service published it; empty when it is not known.
func (o options) role() string {
	return o.node().Role
}

func (o options) node() (n ha.NodeStatus) {
	fi, err := os.Lstat(filepath.Dir(o.haStatus))
	if err != nil {
		return n
	}
	own, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return n
	}
	n, _, _ = ha.ReadNodeMaxAge(o.haStatus, time.Now(), int(own.Uid), roleAge) // an error comes with an empty role
	return n
}

// roleWatch looks whether the role goes while this node waits.
type roleWatch struct{ since time.Time }

// standbyFor is how long a node has to be a standby that hears no active one. After a crash of its HA service a node is that for a moment and may be active again; an HA service
// that was stopped says it with its last word, before the other node has taken the role.
const standbyFor = 10 * time.Second

func (w *roleWatch) gone(n ha.NodeStatus, now time.Time) bool {
	if n.Role != "standby" {
		w.since = time.Time{}
		return false
	}
	if w.since.IsZero() {
		w.since = now
	}
	return n.Pair != nil && n.Pair.Peer.Role == "active" || now.Sub(w.since) >= standbyFor
}

// confirm waits until the service answers, and looks whether it has the calls it was given.
func (o options) confirm(ctx context.Context, st *keepcalls.Store, rpc binrpc.RPC) error {
	start := st.Started()
	if err := answers(ctx, rpc); err != nil {
		return err
	}
	missing, merr := st.Missing(start, keepcalls.Dump(rpc))
	err := st.Confirm(start)
	if missing > 0 {
		o.correct(func(r *keepcalls.Result) {
			r.Calls, r.LeftOut = max(r.Calls-missing, 0), r.LeftOut+missing
			r.Problem = fmt.Sprintf("the signalling service came up without all it needs for %d calls: its shared memory is too small (security.limits.shared_memory_mb)", missing)
		})
	}
	if b, rerr := os.ReadFile(o.script); rerr == nil {
		if plan, perr := keepcalls.ReadPlan(string(b)); perr == nil {
			merr = errors.Join(merr, o.settle(ctx, st, plan, start, rpc, settleWait))
		}
	}
	return errors.Join(err, merr)
}

// settle says which calls of a start are heard after all, and ends those that ended before it, once the relay says which they are. What it does not say in this time is left to the next one.
func (o options) settle(ctx context.Context, st *keepcalls.Store, plan keepcalls.Plan, start string, rpc binrpc.RPC, wait time.Duration) error {
	defer sessions(st, plan, func() relayIs { return relayState(ctx) })()
	for began := time.Now(); ; time.Sleep(settleEvery) {
		spared, err := st.Heard(ctx, start, keepcalls.Dump(rpc))
		if spared > 0 {
			o.correct(func(r *keepcalls.Result) { r.Spared(spared) })
		}
		if err == nil {
			break
		}
		if ctx.Err() != nil || time.Since(began) >= wait {
			return err
		}
	}
	ended, silent, err := st.Look(ctx, start, keepcalls.Dump(rpc), keepcalls.End(rpc), time.Sleep)
	if ended+silent > 0 {
		o.correct(func(r *keepcalls.Result) { r.Looked(ended, silent) })
	}
	return err
}

// correct changes what restore said, when more is known, and says it.
func (o options) correct(f func(*keepcalls.Result)) {
	var r keepcalls.Result
	if keepcalls.ReadJSON(o.result, &r) != nil {
		return
	}
	f(&r)
	_, _ = fmt.Fprintf(o.stdout, "now %d calls are kept (%d of them without audio), %d left out, %d ended meanwhile\n", r.Calls, r.Silent, r.LeftOut, r.Ended)
	if r.Problem != "" {
		_, _ = fmt.Fprintln(o.stderr, "calls were lost:", r.Problem)
	}
	if err := keepcalls.WriteJSON(o.result, r); err != nil {
		_, _ = fmt.Fprintln(o.stderr, "osbc-keepcalls:", err)
	}
}

// answers waits until the service answers.
func answers(ctx context.Context, rpc binrpc.RPC) error {
	for end := time.Now().Add(confirmWait); ; {
		_, err := rpc("dlg.stats_active")
		if err == nil {
			return nil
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
		up := st.Started() // before it is asked: what answers now is that start, or one before it whose confirmation is long over
		n, err := st.Copy(plan, keepcalls.Dump(rpc))
		took := time.Since(start) // of the copy alone: the relay may take its time below
		if err == nil {
			err = keepcalls.WriteJSON(o.now, n)
		}
		if err == nil {
			// it answers, so it is up: for a start whose own confirmation gave up too early, or did not hear from the relay
			// in this order: a confirmation empties the tables, and what is stored after it stays
			err = errors.Join(st.Confirm(up), o.settle(ctx, st, plan, up, rpc, 0), o.keepForAKill(ctx, st, plan, rpc))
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
		t := time.NewTimer(max(copyEvery, copyShare*took))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// keepForAKill completes what a kill leaves behind: the copy says which sessions the relay holds, and the transfers that are expected are written out (at a stop
// that is not a kill the service does that itself).
func (o options) keepForAKill(ctx context.Context, st *keepcalls.Store, plan keepcalls.Plan, rpc binrpc.RPC) error {
	done := sessions(st, plan, func() relayIs { return relayState(ctx) })
	err := st.Mark(ctx)
	done()
	if plan.Refer {
		err = errors.Join(err, st.KeepTransfers(rpc))
	}
	return err
}

func (o options) drain(ctx context.Context, st *keepcalls.Store, rpc binrpc.RPC) error {
	// Whatever ends a service that answers at this point is a request; one that has ended by itself does not answer any more. When only its main process was killed, the others may.
	if _, err := rpc("dlg.stats_active"); err == nil && !mainEnded() {
		if err := st.Asked(); err != nil {
			_, _ = fmt.Fprintln(o.stderr, "osbc-keepcalls:", err)
		}
	}
	// a host that goes down ends every call, and a standby only holds copies of the calls of the other node
	if o.role() == "standby" || hostStops(ctx) {
		return nil
	}
	sv, n, role := keepcalls.Talk(rpc), 0, roleWatch{}
	sv.Settled = o.settledJustNow()
	sv.Over = func() bool { // a switchover, a stop of the HA service or of the host can come in the wait
		n++
		return role.gone(o.node(), time.Now()) || n%hostEvery == 0 && hostStops(ctx)
	}
	d, err := st.Drain(ctx, sv, time.Sleep)
	if err != nil {
		return fmt.Errorf("the signalling service does not answer, so there is nothing to wait for: %w", err)
	}
	if d.Cut > 0 {
		_, _ = fmt.Fprintf(o.stdout, "the service stops after a wait of %.0f s: %d calls that are being set up are cut (503), %d of them emergency calls; %d calls are up and are kept\n", d.WaitedSeconds, d.Cut, d.CutUrgent, d.Up)
	} else {
		_, _ = fmt.Fprintf(o.stdout, "the service stops after a wait of %.0f s: no call is being set up; %d calls are up and are kept\n", d.WaitedSeconds, d.Up)
	}
	return keepcalls.WriteJSON(o.drained, d)
}

// look is the question before a change of the configuration restarts the service: does a 911 call still ring after the wait for it? The helper that makes the
// change reads the answer. A service that does not run (systemd says so) has no call, and a standby only holds copies of the calls of the other node. With no
// answer of a service that may run nothing is written, and the helper takes it that it is not known.
func (o options) look(ctx context.Context, st *keepcalls.Store, rpc binrpc.RPC) error {
	n := 0
	_, err := rpc("dlg.stats_active")
	switch {
	case err != nil && !notRunning(ctx):
		return fmt.Errorf("the signalling service does not answer and is not stopped: it is not known whether a 911 call rings: %w", err)
	case err == nil && o.role() != "standby":
		sv, role := keepcalls.Talk(rpc), roleWatch{}
		sv.Over = func() bool { return role.gone(o.node(), time.Now()) }
		hold := st.Hold
		if o.settleCalls {
			hold = st.Settle
		}
		if n, err = hold(ctx, sv, time.Sleep); err != nil {
			return fmt.Errorf("the signalling service does not say whether a 911 call rings: %w", err)
		}
	}
	if n > 0 {
		_, _ = fmt.Fprintf(o.stdout, "%d calls to 911 still ring: the service is not restarted\n", n)
	}
	return keepcalls.WriteJSON(o.guard, keepcalls.Guard{Time: time.Now(), Ringing: n, Settled: o.settleCalls && n == 0})
}

// settledJustNow says whether this stop follows the last look of a change at once, and takes the mark: it holds for one stop.
func (o options) settledJustNow() bool {
	var g keepcalls.Guard
	if keepcalls.ReadJSON(o.guard, &g) != nil || !g.Settled || g.Ringing != 0 {
		return false
	}
	if age := time.Since(g.Time); age < -5*time.Second || age > keepcalls.SettledFor {
		return false
	}
	g.Settled = false
	return keepcalls.WriteJSON(o.guard, g) == nil
}

// hostEvery is how often a wait asks systemd whether the host goes down: about every five seconds.
const hostEvery = 10

func hostStops(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "/usr/bin/systemctl", "is-system-running").Output() //nolint:gosec // a fixed program and arguments; it exits 1 for every state but "running"
	return strings.TrimSpace(string(out)) == "stopping"
}
