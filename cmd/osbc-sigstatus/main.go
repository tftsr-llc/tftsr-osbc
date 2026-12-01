// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-sigstatus is the helper (a user of its own, not root) that tells the management service how the signalling service and the media relay are doing: it
// asks systemd and the signalling service's control socket, and publishes the answers (internal/sigstatus). It never changes anything.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// the programs it runs, by absolute path: nothing is found through PATH
var programs = map[string]string{"systemctl": "/usr/bin/systemctl", "kamcmd": "/usr/sbin/kamcmd"}

const (
	runTimeout = 5 * time.Second
	maxOutput  = 1 << 20
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, execRun, time.Now, os.Geteuid()))
}

func usage(stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "usage: osbc-sigstatus publish [-out FILE]   (writes the state of the signalling service and the media relay)")
	return 2
}

func run(args []string, stdout, stderr io.Writer, runner sigstatus.Run, now func() time.Time, euid int) int {
	if len(args) == 0 || args[0] != "publish" {
		return usage(stderr)
	}
	fs := flag.NewFlagSet("osbc-sigstatus publish", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outFile := fs.String("out", sigstatus.DefaultFile, "where the state is written")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	if euid == 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-sigstatus: publish does not run as root: the unit runs it as a user of its own in the group of the signalling service")
		return 1
	}
	st := sigstatus.Collect(runner, now())
	if err := sigstatus.Publish(*outFile, st); err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-sigstatus:", err)
		return 1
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
