// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-cdr is the call detail record service (internal/cdr, docs/CDR.md). It reads the records the signalling service queues when a call ends, writes
// them to its own store on disk, and publishes a status the API reads (a store that cannot be written is an alarm, never a reason to stop a call). It has no
// network: it talks to the signalling service's control socket and to its own directory.
//
//	osbc-cdr [run] [-state /var/lib/osbc-cdr] [-config /etc/osbc-cdr/osbc.json]
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// rpc is the signalling service's control socket (the tests change it).
var rpc binrpc.RPC = binrpc.Socket(sigstatus.ControlSocket, 5*time.Second)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	rc := realMain(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(rc)
}

// realMain returns 2 for a mistake in the arguments (the unit does not restart on it) and 1 for anything else.
func realMain(ctx context.Context, args []string, _, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("osbc-cdr", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := fs.String("state", "/var/lib/osbc-cdr", "the directory of the store (an absolute path)")
	cfg := fs.String("config", "/etc/osbc-cdr/osbc.json", "the file of the limits (an absolute path)")
	every := fs.Duration("interval", time.Second, "between two readings of the queue")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || !filepath.IsAbs(*state) || !filepath.IsAbs(*cfg) || *every < 10*time.Millisecond || *every > 30*time.Second {
		_, _ = fmt.Fprintln(stderr, "osbc-cdr: -state and -config take absolute paths, -interval is from 10ms to 30s, and no other argument is taken")
		return 2
	}
	if err := cdr.Run(ctx, cdr.ServiceOptions{StateDir: *state, ConfigPath: *cfg, RPC: rpc, Interval: *every, Log: stderr}); err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-cdr:", err)
		return 1
	}
	return 0
}
