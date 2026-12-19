// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-lost is the LoST routing sidecar (internal/lost, docs/LOST.md): it listens on loopback only, takes what a SIP request says about the caller's
// location and answers with the name of a configured trunk or the reason there is none. It reads the lost section of the OSBC configuration installed for it
// (/etc/osbc-lost/osbc.json) and the files of its TLS context from the same folder; without that file, or without a lost section, it serves nothing.
//
//	osbc-lost [run]  [-config FILE] [-tls-dir DIR] [-listen ADDR:PORT] [-status-listen ADDR:PORT] [-max-requests N]   serve until stopped
//	osbc-lost check  [-config FILE] [-tls-dir DIR]                                         check the configuration and its files (no network)
//	osbc-lost dropin [-config FILE] [-resolv-conf FILE]                                    print the unit drop-in that allows the LoST servers' addresses
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/lost"
)

// geteuid is os.Geteuid; the tests change it (CI runs them as root).
var geteuid = os.Geteuid

const (
	defaultConfig      = "/etc/osbc-lost/osbc.json"
	defaultTLSDir      = "/etc/osbc-lost"
	defaultListen      = "127.0.0.1:8095" // for the signalling service alone: the unit's nftables rule (osbc-lost-guard.nft) names this port
	defaultStatus      = "127.0.0.1:8096"
	defaultResolvConf  = "/etc/resolv.conf"
	defaultMaxRequests = 1024
	maxMaxRequests     = 10000
	maxTLSFile         = 1 << 20
	stopTimeout        = 3 * time.Second
	resolveTimeout     = 10 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	rc := realMain(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(rc)
}

func usage(stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "usage: osbc-lost [run] [-config FILE] [-tls-dir DIR] [-listen ADDR:PORT] [-status-listen ADDR:PORT] [-max-requests N]\n"+
		"       osbc-lost check [-config FILE] [-tls-dir DIR]\n       osbc-lost dropin [-config FILE] [-resolv-conf FILE]")
	return 2
}

// realMain returns 2 for a mistake in the arguments, the configuration or its files (the unit does not restart on it) and 1 for anything else.
func realMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cmd := "run"
	if len(args) > 0 && (args[0] == "run" || args[0] == "check" || args[0] == "dropin") {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("osbc-lost "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", defaultConfig, "the configuration file")
	tlsDir, listen, resolvConf, maxRequests := new(string), new(string), new(string), new(int)
	statusListen := new(string)
	if cmd != "dropin" {
		tlsDir = fs.String("tls-dir", defaultTLSDir, "the folder of the files of the TLS context")
	} else {
		resolvConf = fs.String("resolv-conf", defaultResolvConf, "the name servers allowed when a server is a name")
	}
	if cmd == "run" {
		listen = fs.String("listen", defaultListen, "the loopback address to listen on")
		statusListen = fs.String("status-listen", defaultStatus, "the loopback address of health and counters")
		maxRequests = fs.Int("max-requests", defaultMaxRequests, "the most requests handled at once")
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	fail := func(rc int, err error) int {
		_, _ = fmt.Fprintln(stderr, "osbc-lost:", err)
		return rc
	}
	c, err := load(*path)
	if err != nil {
		return fail(2, err)
	}
	if c.LoST == nil {
		_, _ = fmt.Fprintln(stdout, "osbc-lost: the configuration has no lost section: nothing to do")
		return 0
	}
	if cmd == "dropin" {
		out, err := dropIn(ctx, c, *resolvConf, resolveHost)
		if err != nil {
			return fail(1, err)
		}
		_, _ = io.WriteString(stdout, out)
		return 0
	}
	rc, err := routerConfig(c, *tlsDir)
	if err != nil {
		return fail(2, err)
	}
	if cmd == "run" {
		if *maxRequests < 1 || *maxRequests > maxMaxRequests {
			return fail(2, fmt.Errorf("-max-requests must be 1 to %d", maxMaxRequests))
		}
		if !loopback(*listen) || !loopback(*statusListen) {
			return fail(2, errNotLoopback)
		}
		if geteuid() == 0 {
			return fail(1, errors.New("it does not run as root: the unit runs it as the user osbc-lost"))
		}
		rc.MaxInFlight = *maxRequests // no more queries than requests
	}
	observe, done, err := record(ctx, c, net.JoinHostPort("127.0.0.1", strconv.Itoa(config.I3Port)))
	if err != nil {
		return fail(1, err)
	}
	defer done()
	rc.Observe = observe
	router, err := lost.New(rc)
	if err != nil {
		return fail(2, err)
	}
	defer router.Close()
	if cmd == "check" {
		_, _ = fmt.Fprintln(stdout, "osbc-lost: the configuration is valid")
		return 0
	}
	service := c.LoST.Service
	if service == "" {
		service = "urn:service:sos"
	}
	a := newAPI(func(ctx context.Context, q lost.Query) (string, lost.Reason) {
		d := router.Route(ctx, q)
		trunk, _ := d.Trunk()
		return trunk, d.Reason()
	}, router.Unavailable, service, *maxRequests, stderr)
	a.servers = len(c.LoST.Servers)
	l, err := routingListener(*listen, 2**maxRequests)
	if err != nil {
		return fail(1, err)
	}
	_, _ = fmt.Fprintf(stdout, "osbc-lost: listening on %s\n", l.Addr())
	// any local user can bind the status port first, so routing goes on without it
	sl, err := listenLoopback(*statusListen, statusConns)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-lost: no health or counters:", err)
	} else {
		_, _ = fmt.Fprintf(stdout, "osbc-lost: status on %s\n", sl.Addr())
	}
	if err := serve(ctx, a, l, sl, stderr); err != nil {
		return fail(1, err)
	}
	return 0
}

// serve serves routing on l and, unless sl is nil, health and counters on sl, until ctx ends.
func serve(ctx context.Context, a *api, l, sl net.Listener, stderr io.Writer) error {
	srv, status := a.server(a.handler()), a.server(a.status())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	if sl != nil {
		go func() { // its failure is said and is no reason to stop routing
			if err := status.Serve(sl); !errors.Is(err, http.ErrServerClosed) {
				_, _ = fmt.Fprintln(stderr, "osbc-lost: no health or counters:", err)
			}
		}()
	}
	select {
	case err := <-served:
		_, _ = srv.Close(), status.Close()
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
	defer cancel()
	_ = status.Close()
	if err := srv.Shutdown(stop); err != nil && !errors.Is(err, http.ErrServerClosed) {
		_ = srv.Close()
	}
	return nil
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

// routerConfig makes the router's configuration of a validated one that has a lost section. The files of the TLS context are read from tlsDir under their own
// names: the service has no right to /etc/osbc/tls, which holds every private key of the SBC.
func routerConfig(c config.Config, tlsDir string) (lost.Config, error) {
	l := c.LoST
	out := lost.Config{Servers: l.Servers, Trunks: map[string][]string{}, InsecureHTTP: l.InsecureHTTP, DereferenceHosts: l.DereferenceHosts, ServerTimeout: l.Timeout(), MaxCache: l.MaxCache()}
	for _, t := range c.Trunks {
		if len(t.LoSTURIs) > 0 {
			out.Trunks[t.Name] = t.LoSTURIs
		}
	}
	i := slices.IndexFunc(c.TLSContexts, func(t config.TLSContext) bool { return t.Name == l.TLSContext })
	if l.TLSContext == "" || i < 0 {
		return out, nil // http only: Validate has refused an https server without a context
	}
	tc := c.TLSContexts[i]
	here := func(p string) string { return filepath.Join(tlsDir, filepath.Base(p)) }
	ca, err := readBounded(here(tc.CAFile))
	if err != nil {
		return out, fmt.Errorf("ca_file: %w", err)
	}
	out.RootCAs = x509.NewCertPool()
	if !out.RootCAs.AppendCertsFromPEM(ca) {
		return out, fmt.Errorf("ca_file %s holds no certificate", here(tc.CAFile))
	}
	if tc.HasIdentity() {
		cert, err := readBounded(here(tc.CertificateFile))
		if err != nil {
			return out, fmt.Errorf("certificate_file: %w", err)
		}
		key, err := readBounded(here(tc.PrivateKeyFile))
		if err != nil {
			return out, fmt.Errorf("private_key_file: %w", err)
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return out, fmt.Errorf("the client certificate and key: %w", err)
		}
		out.ClientCertificate = &pair
	}
	return out, nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a validated file name in the service's folder
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxTLSFile+1))
	if err == nil && len(b) > maxTLSFile {
		err = fmt.Errorf("%s is too large", path)
	}
	return b, err
}

var errNotLoopback = errors.New("-listen and -status-listen must be a loopback IP address and a port (127.0.0.1:8095)")

// loopback accepts an address written as a loopback IP and a port, and no name, wildcard, zone or mapped form.
func loopback(address string) bool {
	a, err := netip.ParseAddrPort(address)
	return err == nil && !a.Addr().Is4In6() && a.Addr().Zone() == "" && a.Addr().IsLoopback()
}

// listenLoopback listens on a loopback address, with at most maxConns connections open.
func listenLoopback(address string, maxConns int) (net.Listener, error) {
	if !loopback(address) {
		return nil, errNotLoopback
	}
	l, err := net.Listen("tcp", address) //nolint:noctx // closed by the server
	if err != nil {
		return nil, err
	}
	return newCapped(l, maxConns), nil
}

func resolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// dropIn is the drop-in of osbc-lost.service that lets it reach the configured servers and nothing else (the unit itself allows loopback). A server written
// as a name is allowed at the addresses it has now, and the name servers of resolvConf with it.
func dropIn(ctx context.Context, c config.Config, resolvConf string, resolve func(context.Context, string) ([]netip.Addr, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	allow := map[string]bool{}
	names := false
	var hosts []string // what is dialled: the servers, then the location servers
	for i, s := range c.LoST.Servers {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("server %d: not a URL", i+1)
		}
		hosts = append(hosts, u.Hostname())
	}
	for i, h := range c.LoST.DereferenceHosts {
		host, _, err := net.SplitHostPort(h)
		if err != nil {
			return "", fmt.Errorf("dereference host %d: not host:port", i+1)
		}
		hosts = append(hosts, host)
	}
	for i, host := range hosts {
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{a}
		} else {
			names = true
			if addrs, err = resolve(ctx, host); err != nil {
				return "", fmt.Errorf("address %d (%d servers first): %w", i+1, len(c.LoST.Servers), err)
			}
		}
		n := 0
		for _, a := range addrs {
			if a = a.Unmap().WithZone(""); lost.Dialable(a) {
				allow[a.String()], n = true, n+1
			}
		}
		if n == 0 {
			return "", fmt.Errorf("address %d (%d servers first) has no address that may be dialled", i+1, len(c.LoST.Servers))
		}
	}
	if names {
		b, err := readBounded(resolvConf)
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != "nameserver" {
				continue
			}
			if a, err := netip.ParseAddr(f[1]); err == nil && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback() {
				allow[a.WithZone("").String()] = true
			}
		}
	}
	list := make([]string, 0, len(allow))
	for a := range allow {
		list = append(list, a)
	}
	slices.Sort(list)
	out := "# Made by `osbc-lost dropin` from the lost section: the addresses the LoST sidecar may reach besides loopback.\n[Service]\n"
	for _, a := range list {
		out += "IPAddressAllow=" + a + "\n"
	}
	return out, nil
}
