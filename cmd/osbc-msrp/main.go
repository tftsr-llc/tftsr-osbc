// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-msrp is the MSRP relay of text-to-911 and RCS (internal/msrp, docs/MSRP.md). The signalling service opens and ends sessions on a loopback
// address; the peers connect to the listen addresses, which are service addresses of the SBC.
//
//	osbc-msrp check -config FILE
//	osbc-msrp dropin -config FILE   (the drop-in of the socket unit, on the standard output)
//	osbc-msrp [run] -config FILE
//	osbc-msrp [run] [-control ADDR:PORT] [-listen ADDR:PORT[,ADDR:PORT...]] [-max-sessions N] [-max-message BYTES]
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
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

// parseConfig reads the configuration file; the tests change it (the real one accepts only the addresses of a real SBC).
var parseConfig = msrp.ParseServiceConfig

// interfaceAddrs are the addresses of the host's interfaces.
func interfaceAddrs() []netip.Addr {
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}

func loopback(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr().IsLoopback() && ap.Port() != 0
}

// realMain returns 2 for a mistake in the arguments (the unit does not restart on it) and 1 for anything else.
func realMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	mode := "run"
	if len(args) > 0 && (args[0] == "run" || args[0] == "check" || args[0] == "dropin") {
		mode, args = args[0], args[1:]
	}
	check := mode != "run" // check and dropin only read the file
	fs := flag.NewFlagSet("osbc-msrp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	control := fs.String("control", defaultControl, "the loopback address of the control interface")
	listen := fs.String("listen", defaultListen, "the addresses the peers connect to, separated by commas")
	maxSessions := fs.Int("max-sessions", msrp.DefaultConfig.MaxSessions, "the most sessions at once")
	maxMessage := fs.Int64("max-message", msrp.DefaultConfig.MaxMessage, "the most bytes of one message")
	confFile := fs.String("config", "", "a configuration file (written by the SBC), instead of the other options")
	statusFile := fs.String("status", "", "where the counters are published for the management service; none when empty")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-msrp: no arguments are taken, only options")
		return 2
	}
	var types, fileTypes []string
	var maxFile, fileRate, fileRateAll int64
	var secure *msrp.ServiceTLS
	var secureAddrs []string
	var tlsCfg *msrp.TLSConfig
	var callerRoots *x509.CertPool
	var trunkRoots map[string]*x509.CertPool
	var revocations msrp.Revocations
	if check && *confFile == "" {
		_, _ = fmt.Fprintln(stderr, "osbc-msrp: check and dropin need -config")
		return 2
	}
	if *confFile != "" {
		if fs.NFlag() != 1 && (fs.NFlag() != 2 || *statusFile == "") {
			_, _ = fmt.Fprintln(stderr, "osbc-msrp: -config takes no other option than -status")
			return 2
		}
		f, err := os.Open(*confFile)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-msrp:", err)
			return 2
		}
		sc, err := parseConfig(f)
		_ = f.Close()
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-msrp: the configuration file:", err)
			return 2
		}
		if mode == "dropin" {
			_, _ = io.WriteString(stdout, sc.SocketDropIn())
		} else if sc.TLS != nil {
			// the certificate and key are next to the configuration: a relay that could not present them must not be started
			tlsCfg, callerRoots, trunkRoots, err = sc.TLS.Load(filepath.Dir(*confFile))
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "osbc-msrp:", err)
				return 2
			}
			if err := namesAddresses(tlsCfg, sc.SecureListen()); err != nil {
				_, _ = fmt.Fprintln(stderr, "osbc-msrp:", err)
				return 2
			}
		}
		if check {
			return 0
		}
		*control, *listen, types = sc.Control, strings.Join(sc.Listen, ","), sc.ContentTypes
		fileTypes, maxFile = sc.FileTypes, sc.MaxFileBytes
		fileRate, fileRateAll = sc.FileBytesPerSecond, sc.FileBytesPerSecondAll
		secure, secureAddrs = sc.TLS, sc.SecureListen()
		if sc.MaxSessions != 0 {
			*maxSessions = sc.MaxSessions
		}
		if sc.MaxMessageBytes != 0 {
			*maxMessage = sc.MaxMessageBytes
		}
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
	var own, serves []netip.Addr
	var relayPort uint16
	named := true // every listen address is an address, not "every address"
	for _, a := range strings.Split(*listen, ",") {
		ap, err := netip.ParseAddrPort(a)
		if err != nil || ap.Port() == 0 {
			return fail(2, fmt.Errorf("-listen: %q is not an address and a port", a))
		}
		if len(addrs) > 0 && ap.Port() != relayPort {
			return fail(2, errors.New("-listen: every address must have the same port (it is the one the descriptions of the sessions name)"))
		}
		relayPort = ap.Port()
		addrs = append(addrs, a)
		if ap.Addr().IsUnspecified() {
			named = false
		} else {
			serves = append(serves, ap.Addr())
		}
		if ap.Addr().IsUnspecified() {
			own = append(own, interfaceAddrs()...) // listening on every address makes every address of the host the SBC's own
		} else {
			own = append(own, ap.Addr())
		}
	}
	opt := msrp.ControlOptions{Port: int(relayPort)}
	if named {
		opt.Own = serves // the descriptions may name only these
	}
	cfg := msrp.DefaultConfig
	cfg.MaxSessions = *maxSessions
	cfg.MaxMessage = *maxMessage
	cfg.OwnAddresses = own
	cfg.TLS = tlsCfg
	if secure != nil {
		opt.SecurePort, opt.CallerRoots, opt.TrunkRoots = secure.Port, callerRoots, trunkRoots
		revocations = secure.Revocations(func(format string, args ...any) { _, _ = fmt.Fprintf(stderr, "osbc-msrp: "+format+"\n", args...) })
		opt.CallerRevoked, opt.TrunkRevoked = revocations.Callers, revocations.Trunks
	}
	if len(types) > 0 {
		cfg.ContentTypes = types
	}
	cfg.FileTypes, cfg.MaxFile = fileTypes, maxFile
	cfg.FileBytesPerSecond, cfg.FileBytesPerSecondAll = fileRate, fileRateAll // 0: the defaults
	relay := msrp.NewRelay(cfg)                                               //nolint:contextcheck // the relay owns the dials it makes and ends them in Close
	defer relay.Close()
	ls, err := openListeners(ctx, *control, append(addrs, secureAddrs...))
	if err != nil {
		return fail(1, err)
	}
	isSecure := map[string]bool{}
	for _, a := range secureAddrs {
		p, err := plain(a)
		if err != nil {
			return fail(2, err)
		}
		isSecure[p] = true
	}
	errc := make(chan error, len(ls.data)+1)
	for _, ln := range ls.data {
		serve := relay.Serve
		if p, err := plain(ln.Addr().String()); err == nil && isSecure[p] {
			serve = relay.ServeTLS // the listeners are told apart by their addresses, not by the order the socket unit hands them over
		}
		go func() {
			if err := serve(ln); !errors.Is(err, net.ErrClosed) {
				errc <- fmt.Errorf("the listener %s ended: %w", ln.Addr(), err) // the unit restarts the program: a relay that takes no connections is down
			}
		}()
	}
	if *statusFile != "" {
		pctx, done := context.WithCancel(ctx)
		defer done()
		go publish(pctx, *statusFile, relay, cfg.MaxSessions, revocations, stderr)
	}
	cln := ls.control
	srv := &http.Server{Handler: msrp.ControlWith(relay, opt), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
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

// statusEvery is how often the status is written.
const statusEvery = 5 * time.Second

// publish writes the relay's status until ctx ends; a failure is said once until it works again.
func publish(ctx context.Context, path string, relay *msrp.Relay, maxSessions int, revocations msrp.Revocations, stderr io.Writer) {
	failing := false
	tick := time.NewTicker(statusEvery)
	defer tick.Stop()
	for {
		now := time.Now()
		err := msrp.WriteStatus(path, msrp.Status{Updated: now, MaxSessions: maxSessions, Stats: relay.Stats(), Lists: revocations.Lists(now)})
		if err != nil && !failing {
			_, _ = fmt.Fprintln(stderr, "osbc-msrp: the status is not published:", err)
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// namesAddresses checks that the relay's certificate names every address it serves securely: a peer verifies it against the address in the relay's URI.
func namesAddresses(cfg *msrp.TLSConfig, listen []string) error {
	leaf, err := x509.ParseCertificate(cfg.Certificate.Certificate[0])
	if err != nil {
		return fmt.Errorf("tls: the relay's certificate: %w", err)
	}
	for _, a := range listen {
		ap, err := netip.ParseAddrPort(a)
		if err != nil {
			return err
		}
		if err := leaf.VerifyHostname(ap.Addr().String()); err != nil {
			return fmt.Errorf("tls: the relay's certificate does not name %s: no peer would take it", ap.Addr())
		}
	}
	return nil
}
