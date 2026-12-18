// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-dialog is the read-only lookup helper of the recording service (internal/siprec, docs/SIPREC.md). It answers one question on a unix socket:
// the dialog data of an answered call, by its Call-ID. It asks the signalling service nothing else, so the recording service, which talks to outside
// recording servers, never holds the signalling service's control socket.
//
//	osbc-dialog [run] -socket /run/osbc-dialog/lookup.sock
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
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
	fs := flag.NewFlagSet("osbc-dialog", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sock := fs.String("socket", "", "the unix socket to serve on (an absolute path)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *sock == "" || !filepath.IsAbs(*sock) {
		_, _ = fmt.Fprintln(stderr, "osbc-dialog: -socket takes an absolute path, and no other argument is taken")
		return 2
	}
	_ = os.Remove(*sock) // the socket of an earlier run
	old := syscall.Umask(0o117)
	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", *sock)
	syscall.Umask(old)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-dialog:", err)
		return 1
	}
	if err := siprec.ServeLookups(ctx, l, rpc); !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintln(stderr, "osbc-dialog:", err)
		return 1
	}
	return 0
}
