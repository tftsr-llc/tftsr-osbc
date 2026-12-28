// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-mediafw keeps the media firewall's sets of host names current and reads its count of dropped packets (internal/mediafw). It runs as root with
// CAP_NET_ADMIN alone, every few seconds while a media address is closed (osbc-mediafw.timer), and before the rules are loaded after a change.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/hostdns"
	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
)

const usage = "usage: osbc-mediafw FILE   (FILE is the generated " + mediafw.ConfigFile + ")"

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	if len(args) != 1 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	b, err := os.ReadFile(args[0]) //nolint:gosec // the file is named by the unit
	var c mediafw.Config
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-mediafw:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dns := hostdns.NewResolver("/etc/hosts", "/etc/resolv.conf")
	r := &mediafw.Runner{
		Config: c, Own: own(), State: mediafw.StatePath, Shared: []string{hostdns.StatePath, hostdns.RunPath}, NamesDir: mediafw.NamesDir, Status: mediafw.StatusPath, Lookup: dns.Lookup, Now: hostdns.Now,
		Say: func(s string) { _, _ = fmt.Fprintln(stderr, "osbc-mediafw:", s) },
		Nft: func(args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, "/usr/sbin/nft", args...) //nolint:gosec // fixed program; the arguments are constants and our own file
			out, err := cmd.Output()
			if e, ok := err.(*exec.ExitError); ok { //nolint:errorlint // Output returns it unwrapped
				err = fmt.Errorf("%w: %s", err, e.Stderr)
			}
			return out, err
		},
	}
	if s := r.Run(ctx); s.Failed != "" {
		r.Say(s.Failed)
		return 1
	}
	return 0
}

// own are the addresses this host has now: no answer of DNS may give one of them.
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
