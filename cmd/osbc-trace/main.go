// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-trace is the on-demand SIP trace (internal/trace, docs/TRACE.md). It starts and ends a trace in the signalling service, takes the messages it
// caught, cuts out what may not be shown, and keeps the rest in memory for the management service, which asks over a unix socket. It has no network and writes no
// file: a trace is gone when it is cleared or the service ends.
//
//	osbc-trace [run] [-sock /run/osbc-trace/trace.sock]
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
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

// rpc is the signalling service's control socket (the tests change it).
var rpc binrpc.RPC = binrpc.Socket(sigstatus.ControlSocket, 2*time.Second)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	rc := realMain(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(rc)
}

// realMain returns 2 for a mistake in the arguments (the unit does not restart on it) and 1 for anything else.
func realMain(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("osbc-trace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sock := fs.String("sock", trace.SocketPath, "the socket the management service asks (an absolute path)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || !filepath.IsAbs(*sock) {
		_, _ = fmt.Fprintln(stderr, "osbc-trace: -sock takes an absolute path, and no other argument is taken")
		return 2
	}
	if err := trace.NewService(rpc).Run(ctx, *sock); err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-trace:", err)
		return 1
	}
	return 0
}
