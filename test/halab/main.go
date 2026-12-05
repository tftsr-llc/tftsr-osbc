// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

// Command halab is the helper of the live test of the virtual addresses (Linux only): it holds or releases the addresses with the HA package, and listens on an
// interface for what the network would see (gratuitous ARP and unsolicited neighbour advertisements).
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: halab hold|release|held <iface> <prefix>... | listen <iface> <seconds> | ping <address> <milliseconds>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "ping": // halab ping <address> <milliseconds>: whether the gateway probe is answered
		if len(os.Args) < 4 {
			os.Exit(2)
		}
		a, err := netip.ParseAddr(os.Args[2])
		ms, err2 := strconv.Atoi(os.Args[3])
		if err != nil || err2 != nil {
			os.Exit(2)
		}
		g := &ha.ICMPGateway{Addr: a, Timeout: time.Duration(ms) * time.Millisecond}
		fmt.Println("reachable", g.Reachable(context.Background()))
	case "listen":
		if len(os.Args) < 4 {
			os.Exit(2)
		}
		secs, err := strconv.Atoi(os.Args[3])
		if err != nil {
			os.Exit(2)
		}
		listen(os.Args[2], time.Duration(secs)*time.Second)
	case "hold", "release", "held":
		var vips []ha.VIP
		for _, a := range os.Args[3:] {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			vips = append(vips, ha.VIP{Iface: os.Args[2], Prefix: p})
		}
		h := &ha.Holder{VIPs: vips, Net: &ha.IPNet{}}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var err error
		switch os.Args[1] {
		case "hold":
			err = h.Take(ctx)
		case "release":
			err = h.Release(ctx)
		case "held":
			var held bool
			held, err = h.Held(ctx)
			fmt.Println("held", held)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		os.Exit(2)
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// listen prints one line for each gratuitous ARP and each neighbour advertisement that arrives on the interface until the time is up.
func listen(iface string, d time.Duration) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer func() { _ = syscall.Close(fd) }()
	idx, err := ifindex(iface)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: idx}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	fmt.Println("listening")
	buf := make([]byte, 2048)
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil || n < 14 {
			continue
		}
		f := buf[:n]
		switch {
		case f[12] == 0x08 && f[13] == 0x06 && n >= 42:
			fmt.Printf("arp op=%d spa=%d.%d.%d.%d tpa=%d.%d.%d.%d dst=%x\n", f[21], f[28], f[29], f[30], f[31], f[38], f[39], f[40], f[41], f[0:6])
		case f[12] == 0x86 && f[13] == 0xdd && n >= 14+40+32 && f[20] == 58 && f[54] == 136:
			src, _ := netip.AddrFromSlice(f[22:38])
			tgt, _ := netip.AddrFromSlice(f[62:78])
			fmt.Printf("na src=%s target=%s hoplimit=%d flags=%x dst=%x\n", src, tgt, f[21], f[58], f[0:6])
		}
	}
}

func ifindex(name string) (int, error) {
	b, err := os.ReadFile("/sys/class/net/" + name + "/ifindex") //nolint:gosec // a test tool
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}
