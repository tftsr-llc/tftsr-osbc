// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-ha is the service of one node of the HA pair (internal/ha): it sends and hears the heartbeats on the two paths, decides which node is active,
// holds the virtual addresses while it is, fences the peer before it takes over, and publishes its alarm conditions for the management service. It reads the
// runtime file made from the validated configuration, the key of the pair and its epoch file; it never reads the configuration itself.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// the files of the service, where the unit puts them (the unit's directories are in the packaging)
const (
	defaultRuntime = "/etc/osbc-ha-runtime/runtime.json"
	defaultKey     = "/etc/osbc-ha/key"
	defaultEpoch   = "/var/lib/osbc-ha/epoch"
	defaultRecord  = "/var/lib/osbc-ha/peer-heard"
	defaultStatus  = "/run/osbc-ha/status.json"
	defaultCrashes = "/run/osbc-ha/crashes"
	defaultOff     = "/run/osbc-ha/peer-off"
	defaultActive  = "/run/osbc-ha/last-active"
	// the sockets of the replication: this program serves the first (the management service calls it), the management service serves the second
	defaultOutSocket = "/run/osbc-ha-sync/sync.sock"
	defaultInSocket  = "/run/osbc-replica/replica.sock"
	defaultCtlSocket = "/run/osbc-ha-sync/control.sock" // beside the replication socket: the same folder, the same user
	defaultAPIUser   = "osbc"
)

// exitSettings is the exit status of a service that ended to start again on new settings: the unit starts it again on it and does not call it a failure
// (RestartForceExitStatus, SuccessExitStatus).
const exitSettings = 75

// The unit starts a service that crashed again at once. One that ends with an error of its own soon after its start waits first, or it would try, and fill the journal,
// more than once a second.
const (
	startFailed = 5 * time.Second
	startWait   = 2 * time.Second
)

type env struct {
	now func() time.Time
	// uidOf is the user id of a user by name (os/user in the real program)
	uidOf func(name string) (int, error)
	serve func(ctx context.Context, rt ha.Runtime, w ha.Wiring) error
	// for the takeover by hand
	euid     func() int
	stdin    io.Reader
	takeover func(ctx context.Context, path string, uid int) error
	status   func(path string, now time.Time, uid int) (ha.NodeStatus, []alarm.Condition, error)
	sleep    func(time.Duration)
	loopWait func(crashNote string, now time.Time) time.Duration
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, env{now: time.Now, serve: serve, uidOf: uidOf, euid: os.Geteuid, stdin: os.Stdin, takeover: ha.AskTakeover, status: ha.ReadNode, sleep: time.Sleep, loopWait: ha.CrashWait}))
}

func usage(stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "usage: osbc-ha run [-runtime FILE] [-key FILE] [-epoch FILE] [-status FILE]\n       osbc-ha genkey FILE   (makes the key of a pair: copy it to the peer over a channel you trust)\n       osbc-ha session-password [-key FILE] [-out FILE]   (the password of the session database, for the installer)\n       osbc-ha takeover [-confirm PHRASE]   (as root on a standby whose other node is powered off: this node becomes the active node)")
	return 2
}

func uidOf(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

// serve runs the service of the node until the signal to stop: the stop is a planned one, and the active node hands over.
func serve(ctx context.Context, rt ha.Runtime, w ha.Wiring) error {
	svc, closer, err := ha.Assemble(rt, w)
	if err != nil {
		return err
	}
	defer func() { _ = closer.Close() }()
	// A lost log stream (SIGPIPE) must not end the process without the hand-over, and neither must a hangup: both are ignored or are a planned stop.
	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()
	return svc.Run(ctx)
}

func run(args []string, stdout, stderr io.Writer, e env) int {
	if len(args) == 0 {
		return usage(stderr)
	}
	switch args[0] {
	case "genkey":
		if len(args) != 2 {
			return usage(stderr)
		}
		if _, err := ha.GenerateKey(args[1]); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-ha:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "key written to", args[1])
		return 0
	case "session-password":
		return sessionPassword(args[1:], stdout, stderr)
	case "takeover":
		return takeover(args[1:], stdout, stderr, e)
	case "run":
		return runService(args[1:], stderr, e)
	}
	return usage(stderr)
}

// takeover is the taking over by hand on the host itself, for when the management service does not run (docs/OPERATIONS.md): it asks for the phrase, tells the
// running service, and says what came of it.
func takeover(args []string, stdout, stderr io.Writer, e env) int {
	fs := flag.NewFlagSet("takeover", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	confirm := fs.String("confirm", "", "the phrase that says that the other node is powered off (asked for when it is left out)")
	ctlSocket := fs.String("control-socket", defaultCtlSocket, "the socket of the running service")
	statusPath := fs.String("status", defaultStatus, "the status file of the running service")
	haUser := fs.String("ha-user", "osbc-ha", "the user of the running service")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "osbc-ha: "+format+"\n", a...)
		return 1
	}
	if e.euid() != 0 {
		return fail("the takeover is for root on the host; elsewhere use Maintenance, Take over by hand")
	}
	uid, err := e.uidOf(*haUser)
	if err != nil || uid <= 0 || uid == 65534 {
		return fail("the user %q of the running service is not known, or is not one that can be trusted", *haUser)
	}
	if *confirm == "" {
		_, _ = fmt.Fprintf(stdout, "This node becomes the active node and takes the service addresses.\nIF THE OTHER NODE STILL RUNS, TWO NODES ARE ACTIVE AND CALLS FAIL, 911 CALLS TOO.\nPower the other node off first and make sure that it is off.\n\nType %s to go on: ", ha.TakeoverPhrase)
		line, _ := bufio.NewReader(io.LimitReader(e.stdin, 200)).ReadString('\n')
		*confirm = strings.TrimSpace(line)
	}
	if *confirm != ha.TakeoverPhrase {
		return fail("not done: the phrase is %q", ha.TakeoverPhrase)
	}
	asked := e.now()
	if err := e.takeover(context.Background(), *ctlSocket, uid); err != nil {
		var refused *ha.SyncRefused
		if errors.As(err, &refused) {
			return fail("not done: %s", refused.Reason)
		}
		return fail("the running service did not take the request (is osbc-ha.service active? console: show services): %v", err)
	}
	_, _ = fmt.Fprintln(stdout, "Asked. This node listens for the other one once more, and then takes over...")
	for end := e.now().Add(followFor); e.now().Before(end); e.sleep(time.Second) {
		ns, _, err := e.status(*statusPath, e.now(), uid)
		switch {
		case err != nil: // being replaced, or not written yet
		case ns.Role == "active":
			_, _ = fmt.Fprintln(stdout, "This node is the active node now.")
			return 0
		case ns.Pair != nil && ns.Pair.Takeover != nil && ns.Pair.Takeover.State == "failed" && ns.Pair.Takeover.Since != nil && !ns.Pair.Takeover.Since.Before(asked):
			// one that ended before this request is in the file until the service writes it again
			return fail("not done: %s", ns.Pair.Takeover.Reason)
		}
	}
	return fail("this node is not the active node after %s: look at the alarms and at the journal of this service (console: show logs ha; without it: journalctl -u osbc-ha)", followFor)
}

// followFor is longer than a statement stands (a dead time of a minute at most, and 90 s).
const followFor = 3 * time.Minute

// sessionPassword derives the password of the session database of the pair from the key and prints it, or with -out writes it (mode 0640, to the group of the
// user: the installer, which is a member of that group and has no other way to read it, takes it from there). The key itself is read by this program alone.
func sessionPassword(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("session-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", defaultKey, "the key of the pair")
	out := fs.String("out", "", "write the password to this file (mode 0640, replaced whole) instead of printing it")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	key, err := ha.LoadKey(*keyPath)
	if err == nil {
		var pw string
		if pw, err = ha.SessionPassword(key); err == nil {
			if *out == "" {
				_, _ = fmt.Fprintln(stdout, pw)
				return 0
			}
			if err = writePasswordFile(*out, pw+"\n"); err == nil {
				return 0
			}
		}
	}
	if *out != "" {
		_ = os.Remove(*out) // a password of an earlier key must not outlive the key it came from
	}
	_, _ = fmt.Fprintln(stderr, "osbc-ha:", err)
	return 1
}

// writePasswordFile replaces the file whole: a new file in its directory, mode 0640 whatever the umask, synced, renamed.
func writePasswordFile(path, content string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".osbc-pw-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o640); err != nil {
		return fail(err)
	}
	if _, err := f.WriteString(content); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func runService(args []string, stderr io.Writer, e env) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	runtimePath := fs.String("runtime", defaultRuntime, "the runtime file")
	keyPath := fs.String("key", defaultKey, "the key of the pair")
	epochPath := fs.String("epoch", defaultEpoch, "the file of the last epoch")
	recordPath := fs.String("pair-record", defaultRecord, "the file that remembers that the two nodes of the pair have heard each other")
	activePath := fs.String("active-note", defaultActive, "the file in which the active node notes that it is active (gone when the machine starts)")
	crashPath := fs.String("crash-note", defaultCrashes, "the file that says whether the service before this one ended in order (gone when the machine starts)")
	offPath := fs.String("peer-off-note", defaultOff, "the file that remembers over a crash that the other node was confirmed powered off (gone when the machine starts)")
	statusPath := fs.String("status", defaultStatus, "the status file for the management service")
	apiUser := fs.String("api-user", defaultAPIUser, "the user of the management service, which the replication relay serves (empty: no relay)")
	outSocket := fs.String("out-socket", defaultOutSocket, "the socket this program serves for the management service")
	ctlSocket := fs.String("control-socket", defaultCtlSocket, "the socket this program serves for the management service's switchover command")
	inSocket := fs.String("in-socket", defaultInSocket, "the socket the management service serves for this program")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	if d := e.loopWait(*crashPath, e.now()); d > 0 {
		_, _ = fmt.Fprintf(stderr, "osbc-ha: this service crashed ten times or more within ten minutes, and the other node is active: it starts in %s\n", d)
		e.sleep(d)
	}
	began := e.now()
	fail := func(err error) int {
		_, _ = fmt.Fprintln(stderr, "osbc-ha:", err)
		if e.now().Sub(began) < startFailed { // it could not start (a full disk, an address that is not there): the next try will hardly do better in a moment
			e.sleep(startWait)
		}
		return 1
	}
	rt, err := ha.LoadRuntime(*runtimePath)
	if err != nil {
		return fail(fmt.Errorf("the runtime file: %w", err))
	}
	key, err := ha.LoadKey(*keyPath)
	if err != nil {
		return fail(fmt.Errorf("the key: %w", err))
	}
	status := &ha.StatusFile{Path: *statusPath, Now: e.now}
	if err := status.Check(); err != nil {
		return fail(fmt.Errorf("the status directory: %w", err))
	}
	epoch, err := ha.NextStoredEpoch(*epochPath, e.now())
	if err != nil {
		return fail(fmt.Errorf("the epoch file: %w", err))
	}
	logf := func(format string, a ...any) { _, _ = fmt.Fprintf(stderr, format+"\n", a...) } // the lines say where they come from
	w := ha.Wiring{Key: key, Epoch: epoch, Now: e.now, Alarms: status, Logf: logf, RuntimePath: *runtimePath, RecordPath: *recordPath, ActivePath: *activePath, CrashPath: *crashPath, OffPath: *offPath}
	w.Control = &ha.ControlSetup{UID: 0, Socket: *ctlSocket} // without a management service the takeover by root on the host still works
	if *apiUser != "" {
		// the replication is not what a node fails over by: a missing user is a line in the log, and the node runs without the relay
		if uid, err := e.uidOf(*apiUser); err != nil {
			logf("osbc-ha: no replication relay: the user %q is not known", *apiUser)
		} else if uid <= 0 || uid == 65534 || uid == os.Geteuid() {
			logf("osbc-ha: no replication relay: the user %q is root, the unmapped user or this service's own", *apiUser)
		} else {
			w.Relay = &ha.RelaySetup{APIUID: uid, OutSocket: *outSocket, InSocket: *inSocket}
			w.Control = &ha.ControlSetup{UID: uid, Socket: *ctlSocket}
		}
	}
	err = e.serve(context.Background(), rt, w)
	if errors.Is(err, ha.ErrSettingsChanged) {
		_, _ = fmt.Fprintln(stderr, "osbc-ha:", err)
		return exitSettings
	}
	if err != nil {
		return fail(err)
	}
	return 0
}
