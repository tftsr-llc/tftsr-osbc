// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-maint is the root helper of maintenance (docs/MAINTENANCE.md): it takes the quiesce and resume requests the
// unprivileged service writes into its spool directory, saves the state, tells the running signalling service, and writes the answer
// back. A systemd path unit starts it. Every request is a line in the journal, written by a process the service cannot influence.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/shutdown"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

var geteuid = os.Geteuid

// hostLockWait is how long a resume on the host waits for a request from the spool that is being handled: longer than one takes, so
// that a quiesce still being made cannot undo the resume a moment later.
const hostLockWait = 2 * time.Minute

// spoolFaultDelay: see osbc-apply.
var spoolFaultDelay = 30 * time.Second

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, command))
}

// the programs it runs, by absolute path: nothing is found through PATH
var programs = map[string]string{"systemctl": "/usr/bin/systemctl", "kamcmd": "/usr/sbin/kamcmd"}

func command(name string, args ...string) ([]byte, error) {
	path, ok := programs[name]
	if !ok {
		return nil, fmt.Errorf("osbc-maint: %q is not a program of this helper", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, path, args...).Output() //nolint:gosec // one of two programs, with fixed arguments
}

// journal says what was asked and how it ended.
type journal struct {
	*maint.Helper
	out io.Writer
}

func (j journal) done(what string, err error) error {
	if err != nil {
		_, _ = fmt.Fprintln(j.out, "osbc-maint:", what, "failed:", err)
		return err
	}
	_, _ = fmt.Fprintln(j.out, "osbc-maint:", what, "done")
	return nil
}

func (j journal) Quiesce(code int) error {
	return j.done("quiesce "+strconv.Itoa(code), j.Helper.Quiesce(code))
}

// Resume is a person's "maintenance resume". A wait before a shutdown is told first: it would refuse the calls again a second later (internal/shutdown).
func (j journal) Resume() error {
	if err := shutdown.Cancel(j.Root, j.Now()); err != nil && j.Logf != nil {
		j.Logf("a shutdown that waits could not be told: %v", err)
	}
	return j.done("resume", j.Helper.Resume())
}
func (j journal) Force() error {
	return j.done("force (ending the calls that are left)", j.Helper.Force())
}
func (j journal) EndSource(addr string) error {
	return j.done("end the ringing calls from "+strconv.Quote(addr), j.Helper.EndSource(addr))
}

func (j journal) EndCall(callID string) error {
	return j.done("end call "+strconv.Quote(callID), j.Helper.EndCall(callID))
}

// run returns the exit status: 0 done (also a request that was refused: that is an answer), 1 the spool could not be used, 2 bad usage.
func run(args []string, stdout, stderr io.Writer, runner sigstatus.Run) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	usage := func() int {
		out(stderr, "usage: osbc-maint run -spool DIR -owner USER [-root DIR] [-state-dir DIR]")
		out(stderr, "       osbc-maint resume [-root DIR] [-state-dir DIR]   (as root: take calls again without the management service)")
		out(stderr, "       osbc-maint quiesce [-code 480|503] [-root DIR] [-state-dir DIR]   (as root: refuse new calls)")
		out(stderr, "       osbc-maint shutdown-wait [-stopping]   (before a shutdown or reboot: wait for the calls)")
		out(stderr, "       osbc-maint shutdown-force              (as root: the shutdown does not wait)")
		out(stderr, "       osbc-maint shutdown-cancel             (as root: end a wait that a person started, nothing goes down)")
		return 2
	}
	helper := func(root, stateDir string) journal {
		logf := func(format string, a ...any) { _, _ = fmt.Fprintf(stdout, "osbc-maint: "+format+"\n", a...) }
		socket := binrpc.Socket(strings.TrimPrefix(sigstatus.ControlSocket, "unix:"), 5*time.Second)
		return journal{&maint.Helper{Root: root, StateDir: stateDir, Run: runner, RPC: socket, Now: time.Now, Sleep: time.Sleep, Logf: logf, HAOwner: haOwnerFor(root, stateDir)}, stdout}
	}
	if len(args) > 0 && (args[0] == "shutdown-wait" || args[0] == "shutdown-force" || args[0] == "shutdown-abort" || args[0] == "shutdown-cancel" || args[0] == "shutdown-tidy") {
		return runShutdown(args, stdout, stderr, runner, func(root string) *maint.Helper { return helper(root, stateDirUnder(root)).Helper })
	}
	if len(args) > 0 && (args[0] == "resume" || args[0] == "quiesce") {
		fs := flag.NewFlagSet("osbc-maint "+args[0], flag.ContinueOnError)
		fs.SetOutput(stderr)
		root := fs.String("root", "/", "the directory the state is kept under")
		stateDir := fs.String("state-dir", maint.DefaultStateDir, "where the helper records what was asked")
		code := 503
		if args[0] == "quiesce" {
			fs.IntVar(&code, "code", code, "the answer to new calls: 480 or 503")
		}
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return usage()
		}
		if geteuid() != 0 {
			out(stderr, "osbc-maint: "+args[0]+" is run as root")
			return 1
		}
		h := helper(*root, *stateDir)
		h.LockWait = hostLockWait
		do := h.Resume
		if args[0] == "quiesce" {
			do = func() error { return h.Quiesce(code) }
		}
		if do() != nil {
			return 1
		}
		return 0
	}
	if len(args) == 0 || args[0] != "run" {
		return usage()
	}
	fs := flag.NewFlagSet("osbc-maint run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	spool := fs.String("spool", "", "the spool directory of the service")
	owner := fs.String("owner", "", "the user the service runs as")
	root := fs.String("root", "/", "the directory the state is kept under (/ on the SBC)")
	stateDir := fs.String("state-dir", maint.DefaultStateDir, "where the helper records what was asked")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *spool == "" || *owner == "" {
		return usage()
	}
	u, err := user.Lookup(*owner)
	if err != nil {
		out(stderr, "osbc-maint: no such user:", *owner)
		return 2
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		out(stderr, "osbc-maint: the user id of", *owner, "is not a number")
		return 2
	}
	h := helper(*root, *stateDir)
	for {
		res, err := applyspool.Handle(*spool, h, uid)
		switch {
		case errors.Is(err, applyspool.ErrNoRequest):
			return 0
		case errors.Is(err, applyspool.ErrSpool):
			out(stderr, "osbc-maint:", err)
			time.Sleep(spoolFaultDelay)
			return 1
		case err != nil && res.ID == "":
			out(stderr, "osbc-maint: refused request:", err)
		case err != nil:
			out(stderr, "osbc-maint: request", res.ID, "could not be answered:", err)
			return 1
		}
	}
}

// stateDirUnder is the helper's own directory, under another root for a test.
func stateDirUnder(root string) string { return filepath.Join(root, maint.DefaultStateDir) }

// haOwnerFor is haOwner for a helper that keeps its record in the usual places, and nil for one that does not: the HA service reads the helper's record in its
// own place only, so a quiesce recorded elsewhere would not keep a standby from taking over a node that refuses every call.
func haOwnerFor(root, stateDir string) func() (int, error) {
	if root != "/" || stateDir != maint.DefaultStateDir {
		return nil
	}
	return haOwner
}

// haOwner is the user id of the HA service (its status file is believed only when that user wrote it).
func haOwner() (int, error) {
	u, err := user.Lookup("osbc-ha")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}
