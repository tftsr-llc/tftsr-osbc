// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-sigstatus is the helper (a user of its own, not root) that tells the management service how the signalling service and the media relay are doing: it
// asks systemd and the signalling service's control socket, and publishes the answers (internal/sigstatus). It changes one thing: on the active node of a
// pair it has the signalling service remove the unanswered dialogs that have no transaction (sigstatus.RemoveOrphans).
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// the programs it runs, by absolute path: nothing is found through PATH
var programs = map[string]string{"systemctl": "/usr/bin/systemctl", "kamcmd": "/usr/sbin/kamcmd"}

// isActive says whether the HA service of this node says, in a fresh status of its own, that it is the active node of a pair. A test changes it.
var isActive = func(now time.Time) bool {
	u, err := user.Lookup("osbc-ha")
	if err != nil {
		return false // no pair on this host
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return false
	}
	st, _, err := ha.ReadNodeMaxAge(haStatusFile, now, uid, 10*time.Second)
	return err == nil && st.Role == "active"
}

const (
	haStatusFile = "/run/osbc-ha/status.json"
	runTimeout   = 10 * time.Second
	maxOutput    = 16 << 20 // the listing of the dialogs of a busy SBC is megabytes
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, execRun, binrpc.Socket(strings.TrimPrefix(sigstatus.ControlSocket, "unix:"), runTimeout), time.Now, os.Geteuid()))
}

func usage(stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "usage: osbc-sigstatus publish [-out FILE]   (writes the state of the signalling service and the media relay)")
	return 2
}

func run(args []string, stdout, stderr io.Writer, runner sigstatus.Run, rpc binrpc.RPC, now func() time.Time, euid int) int {
	if len(args) == 0 || args[0] != "publish" {
		return usage(stderr)
	}
	fs := flag.NewFlagSet("osbc-sigstatus publish", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outFile := fs.String("out", sigstatus.DefaultFile, "where the state is written")
	dialogsFile := fs.String("dialogs-out", sigstatus.DialogsFile, "where the call IDs of the dialogs are written (for the relay reaper)")
	agentDir := fs.String("snmp-agent-dir", "/run/osbc-snmp-agent", "the folder that is there while the SNMPv3 agent runs: only then is asked for what only it shows")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	if euid == 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-sigstatus: publish does not run as root: the unit runs it as a user of its own in the group of the signalling service")
		return 1
	}
	st := sigstatus.Collect(runner, now())
	// The call IDs of the dialogs, for the reaper that releases relay sessions without one. A listing that cannot be made is not published at all (an empty
	// one would say that no call is up); the old file grows stale and the reaper does nothing. The status says when the last listing was made, and the
	// management service alarms when that stops.
	var dlg *sigstatus.Dialogs
	if st.Kamailio.Serves() {
		if isActive(now()) {
			removed, err := sigstatus.RemoveOrphans(rpc, now(), sigstatus.OrphanAge)
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "osbc-sigstatus: the calls without a transaction were not removed:", err)
			}
			for _, id := range removed {
				_, _ = fmt.Fprintf(stderr, "osbc-sigstatus: unanswered call without a transaction, removal asked: %q\n", id)
			}
		}
		if d, err := sigstatus.CollectDialogs(rpc, now()); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-sigstatus: the dialogs were not listed:", err)
		} else {
			dlg = &d
			n := len(d.CallIDs)
			if d.Up != nil { // the dialogs that were ended and are not yet removed are listed, and are no calls
				n = *d.Up
			}
			st.KeepLongCalls(d.CallIDs)
			d.Calls = sigstatus.Calls(runner, d.CallIDs)
			ringing := sigstatus.RingingLong(d.Calls, now())
			st.RingingLong = &ringing
			st.Dialogs = &sigstatus.DialogsInfo{Time: d.Time, Count: n, Listed: len(d.CallIDs), Early: &d.Early}
		}
	}
	if fi, err := os.Stat(*agentDir); err == nil && fi.IsDir() { // the agent runs: systemd makes the folder with its service, and removes it
		prev, _ := sigstatus.Read(*outFile, now())
		sigstatus.CollectTrunks(runner, rpc, &st, prev)
	}
	if err := sigstatus.Publish(*outFile, st); err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-sigstatus:", err)
		return 1
	}
	if dlg != nil {
		if err := sigstatus.PublishDialogs(*dialogsFile, *dlg); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-sigstatus:", err)
		}
	}
	_, _ = fmt.Fprintf(stdout, "published kamailio=%s relay=%s\n", state(st.Kamailio), state(st.Relay))
	return 0
}

func state(s sigstatus.Service) string {
	switch {
	case !s.Present:
		return "absent"
	case s.Active:
		return "active"
	}
	return "down"
}

// execRun runs one of the known programs with a time limit and returns what it printed (at most maxOutput bytes: more is an error).
func execRun(name string, args ...string) ([]byte, error) {
	path, ok := programs[name]
	if !ok {
		return nil, fmt.Errorf("osbc-sigstatus: %q is not a program this helper runs", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // a fixed program, with arguments the collector itself chose
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin", "LC_ALL=C"}
	var out limited
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	if out.over {
		return nil, fmt.Errorf("osbc-sigstatus: %s printed more than %d bytes", name, maxOutput)
	}
	return out.buf.Bytes(), nil
}

type limited struct {
	buf  bytes.Buffer
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > maxOutput {
		l.over = true
		return len(p), nil
	}
	return l.buf.Write(p)
}
