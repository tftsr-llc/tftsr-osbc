// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// IPNet holds addresses with the ip command (a fixed program; the arguments are an interface name that has been checked and an address that has been parsed)
// and announces them on raw sockets. Run is the way to run a command (the process runner by default).
type IPNet struct {
	Run  func(ctx context.Context, argv []string) (string, error)
	Send func(ctx context.Context, iface string, a netip.Addr) error
}

// fixedPath is where the programs are looked for, and the only PATH a child gets: not the one of the service, which may be writable by someone who must not run
// code as this one.
const fixedPath = "/usr/sbin:/usr/bin:/sbin:/bin"

func childEnv() []string { return []string{"PATH=" + fixedPath, "LC_ALL=C"} }

// lookTool finds a program in the fixed directories and requires it to be a regular file owned by root that group and others cannot write.
func lookTool(name string) (string, error) {
	for _, d := range strings.Split(fixedPath, ":") {
		p := d + "/" + name
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
			continue
		}
		return p, nil
	}
	return "", fmt.Errorf("ha: %s is not installed in %s (or is not owned by root, or others can write it)", name, fixedPath)
}

// cmdTime is the time the ip command is given.
func cmdTime(string) time.Duration { return 5 * time.Second }

func (n *IPNet) run(ctx context.Context, argv ...string) (string, error) {
	if n.Run != nil {
		return n.Run(ctx, argv)
	}
	path, err := lookTool(argv[0])
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, cmdTime(argv[0]))
	defer cancel()
	return runProcess(ctx, append([]string{path}, argv[1:]...))
}

func runProcess(ctx context.Context, argv []string) (string, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // an absolute path of a root-owned program; the arguments are checked by the caller
	cmd.Env = childEnv()
	cmd.WaitDelay = time.Second // a grandchild that keeps the pipe open cannot hold the wait
	out, err := cmd.CombinedOutput()
	if len(out) > 64*1024 {
		out = out[:64*1024]
	}
	if err != nil {
		if len(out) > 512 {
			out = out[:512]
		}
		return "", fmt.Errorf("%s: %w: %s", filepath.Base(argv[0]), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func checkArgs(iface string, p netip.Prefix) error {
	if !ifaceRe.MatchString(iface) {
		return fmt.Errorf("ha: %q is not an interface name", iface)
	}
	if !p.IsValid() || p.Addr().Zone() != "" {
		return errors.New("ha: not a valid address with a prefix")
	}
	return nil
}

// Has says whether the interface has the address with that prefix.
func (n *IPNet) Has(ctx context.Context, iface string, p netip.Prefix) (bool, error) {
	if err := checkArgs(iface, p); err != nil {
		return false, err
	}
	out, err := n.run(ctx, "ip", "-o", "addr", "show", "dev", iface)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i := 0; i+1 < len(f); i++ {
			if f[i] != "inet" && f[i] != "inet6" {
				continue
			}
			got, err := netip.ParsePrefix(f[i+1]) // not a comparison of text: the system prints some addresses in another form
			if err != nil || got.Addr() != p.Addr() {
				continue
			}
			if got != p {
				return false, fmt.Errorf("ha: %s is on %s with another prefix (%s)", p.Addr(), iface, got)
			}
			for _, w := range f[i+2:] {
				if strings.HasPrefix(w, "dadfailed") { // ip -o ends a line with a backslash
					return false, fmt.Errorf("ha: %s on %s failed duplicate address detection: remove it", p, iface)
				}
			}
			return true, nil
		}
	}
	return false, nil
}

// Add puts the address on the interface; an IPv6 one with no duplicate address detection, which would hold it back for a second while the node must answer.
func (n *IPNet) Add(ctx context.Context, iface string, p netip.Prefix) error {
	if err := checkArgs(iface, p); err != nil {
		return err
	}
	if p.Addr().Is4() {
		_, err := n.run(ctx, "ip", "addr", "add", p.String(), "dev", iface)
		return err
	}
	_, err := n.run(ctx, "ip", "-6", "addr", "add", p.String(), "dev", iface, "nodad") // the fence before the take is what replaces duplicate address detection
	return err
}

// Remove takes the address off the interface.
func (n *IPNet) Remove(ctx context.Context, iface string, p netip.Prefix) error {
	if err := checkArgs(iface, p); err != nil {
		return err
	}
	_, err := n.run(ctx, "ip", "addr", "del", p.String(), "dev", iface)
	return err
}

// Announce tells the network the address is here (see sendAnnounce); Send is the way to do it (the raw sockets by default). Only an address that is on the
// interface is announced: a gratuitous ARP for an address that is not this node's would poison the caches of the segment.
func (n *IPNet) Announce(ctx context.Context, iface string, a netip.Addr) error {
	if err := checkArgs(iface, netip.PrefixFrom(a, a.BitLen())); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	on, err := n.hasAddr(ctx, iface, a)
	if err != nil {
		return err
	}
	if !on {
		return fmt.Errorf("ha: %s is not on %s: it is not announced", a, iface)
	}
	if n.Send != nil {
		return n.Send(ctx, iface, a)
	}
	return sendAnnounce(ctx, iface, a)
}

// hasAddr says whether the interface has the address, with any prefix length.
func (n *IPNet) hasAddr(ctx context.Context, iface string, a netip.Addr) (bool, error) {
	out, err := n.run(ctx, "ip", "-o", "addr", "show", "dev", iface)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "inet" || f[i] == "inet6" {
				if got, err := netip.ParsePrefix(f[i+1]); err == nil && got.Addr() == a {
					return true, nil
				}
			}
		}
	}
	return false, nil
}
