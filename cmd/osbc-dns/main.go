// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-dns finds the addresses of the host names of the configuration for the signalling service (docs/CONFIG.md, host names). A timer process of Kamailio
// runs it, as the service's own user; nobody who handles a packet waits for it.
package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostdns"
)

const (
	usage = "usage: osbc-dns known|run FILE   (FILE is the generated osbc-dns.json)"
	// whatever hangs, the timer process gets its answer: it is the only one, and a run that never ended would be the last
	limit      = 150 * time.Second
	rpcLimit   = 3 * time.Second
	controlSoc = "unix:/run/kamailio/kamailio_ctl"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) != 2 || args[0] != "known" && args[0] != "run" {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	time.AfterFunc(limit, func() {
		say("a run took too long and was given up")
		os.Exit(1)
	})
	c, err := hostdns.ReadConfig(args[1])
	if err != nil {
		say(err.Error())
		return 1
	}
	c.Own = append(c.Own, own()...)
	r := &hostdns.Runner{Config: c, State: statePath(os.Getenv("OSBC_DNS_INSTANCE")), RPC: binrpc.Socket(controlSoc, rpcLimit), Now: hostdns.Now, Say: say}
	if args[0] == "known" {
		lines, err := r.Known()
		if err != nil {
			say("the last known addresses cannot be read: " + err.Error())
			return 1
		}
		for _, l := range lines {
			fmt.Println(l)
		}
		return 0
	}
	r.Lookup = hostdns.NewResolver("/etc/hosts", "/etc/resolv.conf").Lookup
	fmt.Println(r.Run(context.Background()))
	return 0
}

// statePath is the file of the addresses. An instance of the template unit (kamailio@NAME) has its own: two services that write one file would each take the
// other's names out of it.
func statePath(instance string) string {
	if instance == "" {
		return hostdns.StatePath
	}
	return filepath.Join(filepath.Dir(hostdns.StatePath), "instance-"+filepath.Base("/"+instance), filepath.Base(hostdns.StatePath))
}

// own are the addresses this host has now, a virtual one of a pair included.
func own() []netip.Addr {
	var out []netip.Addr
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

// say writes one line to the system log, and to the standard error when there is none. It never waits long.
func say(text string) {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(context.Background(), "unixgram", "/dev/log")
	if err == nil {
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err = fmt.Fprintf(c, "<28>osbc-dns: %s", text); err == nil { // daemon.warning
			return
		}
	}
	fmt.Fprintln(os.Stderr, "osbc-dns: "+text)
}
