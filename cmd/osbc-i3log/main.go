// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-i3log is the NENA i3 logging service (internal/i3log, docs/I3-LOGGING.md): it takes the copies of SIP messages the signalling service sends it
// over loopback and delivers them as LogEvents to the configured Logging Services. It reads the i3_logging section of the OSBC configuration installed for it
// (/etc/osbc-i3log/osbc.json) and the files of its TLS context and signing key from the same folder.
//
//	osbc-i3log [run]  [-config FILE] [-tls-dir DIR] [-spool DIR] [-listen ADDR:PORT] [-status FILE] [-no-socket-unit]   serve until stopped
//	osbc-i3log check  [-config FILE] [-tls-dir DIR]                                                   check the configuration and its files (no network)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/service"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/spool"
)

// geteuid is os.Geteuid; the tests change it (CI runs them as root).
var geteuid = os.Geteuid

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	rc := realMain(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(rc)
}

const (
	defaultConfig = "/etc/osbc-i3log/osbc.json"
	defaultTLSDir = "/etc/osbc-i3log"
	defaultSpool  = "/var/lib/osbc-i3log/spool"
	defaultListen = "127.0.0.1:8097" // for the signalling service alone: the unit's nftables rule names this port
	defaultStatus = "/run/osbc-i3log/status.json"
	statusEvery   = 5 * time.Second
	receiveBuffer = 8 << 20 // copies wait here while the process is busy
	activationFD  = 3       // the first descriptor a socket unit hands over
)

func usage(stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "usage: osbc-i3log [run] [-config FILE] [-tls-dir DIR] [-spool DIR] [-listen ADDR:PORT] [-status FILE] [-no-socket-unit]\n"+
		"       osbc-i3log check [-config FILE] [-tls-dir DIR]")
	return 2
}

// realMain returns 2 for a mistake in the arguments, the configuration or its files (the unit does not restart on it) and 1 for anything else.
func realMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cmd := "run"
	if len(args) > 0 && (args[0] == "run" || args[0] == "check") {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("osbc-i3log "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", defaultConfig, "the configuration file")
	tlsDir := fs.String("tls-dir", defaultTLSDir, "the folder of the files of the TLS context and of the signing key")
	spoolDir, listen, status, noSocketUnit := new(string), new(string), new(string), new(bool)
	if cmd == "run" {
		spoolDir = fs.String("spool", defaultSpool, "the folder of the events that wait")
		listen = fs.String("listen", defaultListen, "the loopback address to listen on")
		status = fs.String("status", defaultStatus, "the status file")
		noSocketUnit = fs.Bool("no-socket-unit", false, "open the port itself (a lab): while the service is down any local user can take it")
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	fail := func(rc int, err error) int {
		_, _ = fmt.Fprintln(stderr, "osbc-i3log:", err)
		return rc
	}
	c, err := load(*path)
	if err != nil {
		return fail(2, err)
	}
	if c.I3Logging == nil {
		_, _ = fmt.Fprintln(stdout, "osbc-i3log: the configuration has no i3_logging section: nothing to do")
		return 0
	}
	settings, err := service.Load(c, *tlsDir, *spoolDir)
	if err != nil {
		return fail(2, err)
	}
	targets := make([]spool.Target, len(settings.Servers))
	for i, sc := range settings.Servers {
		client, err := i3log.NewClient(sc)
		if err != nil {
			return fail(2, fmt.Errorf("server %d: %w", i+1, err))
		}
		targets[i] = spool.Target{Name: settings.Names[i], Poster: client}
	}
	if cmd == "check" {
		_, _ = fmt.Fprintln(stdout, "osbc-i3log: the configuration is valid")
		return 0
	}
	if a, err := netip.ParseAddrPort(*listen); err != nil || a.Addr().Is4In6() || a.Addr().Zone() != "" || !a.Addr().IsLoopback() {
		return fail(2, errors.New("-listen must be a loopback IP address and a port ("+defaultListen+")"))
	}
	if geteuid() == 0 {
		return fail(1, errors.New("it does not run as root: the unit runs it as the user osbc-i3log"))
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) && !*noSocketUnit {
		return fail(2, errors.New("there is no socket unit to hand over the port (it keeps other local users off it); -no-socket-unit opens it here, for a lab"))
	}
	conn, err := receivingSocket(*listen)
	if err != nil {
		return fail(1, err)
	}
	defer func() { _ = conn.Close() }()
	if u, ok := conn.(*net.UDPConn); ok {
		_ = u.SetReadBuffer(receiveBuffer) // the kernel gives what net.core.rmem_max allows
	}
	_, _ = fmt.Fprintf(stdout, "osbc-i3log: listening on %s\n", conn.LocalAddr())
	if err := service.Run(ctx, conn, settings, targets, *status, statusEvery); err != nil {
		return fail(1, err)
	}
	return 0
}

// receivingSocket is the socket a socket unit handed over (it holds the port from boot, so no other local user can take it), or one made here.
func receivingSocket(address string) (net.PacketConn, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return net.ListenPacket("udp", address) //nolint:noctx // closed by the caller
	}
	if os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("the socket unit must hand over exactly one socket")
	}
	f := os.NewFile(activationFD, "osbc-i3log.socket")
	if f == nil {
		return nil, errors.New("there is no descriptor of the socket unit")
	}
	defer func() { _ = f.Close() }() // FilePacketConn has its own copy
	conn, err := net.FilePacketConn(f)
	if err != nil {
		return nil, fmt.Errorf("the descriptor of the socket unit: %w", err)
	}
	if got := conn.LocalAddr().String(); got != address {
		_ = conn.Close()
		return nil, fmt.Errorf("the socket unit listens on %s, not on %s", got, address)
	}
	return conn, nil
}

// load reads and validates the configuration, as strictly as the renderer does.
func load(path string) (config.Config, error) {
	f, err := os.Open(path) //nolint:gosec // the path the unit names
	if err != nil {
		return config.Config{}, err
	}
	defer func() { _ = f.Close() }()
	c, err := config.Parse(f)
	if err != nil {
		return config.Config{}, err
	}
	return c, c.Validate()
}
