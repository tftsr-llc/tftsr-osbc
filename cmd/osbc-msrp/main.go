// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-msrp is the MSRP relay of text-to-911 and RCS (internal/msrp, docs/MSRP.md). The signalling service opens and ends sessions on a loopback
// address; the peers connect to the listen addresses, which are service addresses of the SBC.
//
//	osbc-msrp [run] [-control ADDR:PORT] [-listen ADDR:PORT[,ADDR:PORT...]] [-max-sessions N] [-max-message BYTES]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

const (
	defaultControl = "127.0.0.1:8097" // for the signalling service alone: the unit's nftables rule names this port
	defaultListen  = "0.0.0.0:2855"
	stopTimeout    = 3 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	rc := realMain(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(rc)
}

func loopback(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr().IsLoopback()
}

// realMain returns 2 for a mistake in the arguments (the unit does not restart on it) and 1 for anything else.
func realMain(ctx context.Context, args []string, _, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("osbc-msrp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	control := fs.String("control", defaultControl, "the loopback address of the control interface")
	listen := fs.String("listen", defaultListen, "the addresses the peers connect to, separated by commas")
	maxSessions := fs.Int("max-sessions", msrp.DefaultConfig.MaxSessions, "the most sessions at once")
	maxMessage := fs.Int64("max-message", msrp.DefaultConfig.MaxMessage, "the most bytes of one message")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	fail := func(rc int, err error) int {
		_, _ = fmt.Fprintln(stderr, "osbc-msrp:", err)
		return rc
	}
	if !loopback(*control) {
		return fail(2, errors.New("-control must be a loopback address and port"))
	}
	if *maxSessions < 1 || *maxSessions > 100000 || *maxMessage < 1 || *maxMessage > 1<<30 {
		return fail(2, errors.New("-max-sessions or -max-message is out of range"))
	}
	var addrs []string
	for _, a := range strings.Split(*listen, ",") {
		if _, err := netip.ParseAddrPort(a); err != nil {
			return fail(2, fmt.Errorf("-listen: %q is not an address and port", a))
		}
		addrs = append(addrs, a)
	}
	cfg := msrp.DefaultConfig
	cfg.MaxSessions = *maxSessions
	cfg.MaxMessage = *maxMessage
	relay := msrp.NewRelay(cfg) //nolint:contextcheck // the relay owns the dials it makes and ends them in Close
	defer relay.Close()
	var lc net.ListenConfig
	for _, a := range addrs {
		ln, err := lc.Listen(ctx, "tcp", a)
		if err != nil {
			return fail(1, err)
		}
		go func() { _ = relay.Serve(ln) }()
	}
	cln, err := lc.Listen(ctx, "tcp", *control)
	if err != nil {
		return fail(1, err)
	}
	srv := &http.Server{Handler: msrp.Control(relay), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(cln) }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		return fail(1, err)
	}
	sctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()
	_ = srv.Shutdown(sctx) //nolint:contextcheck // the stop has its own time: ctx is already done
	return 0
}
