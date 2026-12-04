// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package ha

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// sendAnnounce tells the network that an address is on this node's interface: gratuitous ARP (a request and a reply, twice) for IPv4, and an unsolicited neighbour
// advertisement (twice) for IPv6, on raw sockets (it needs CAP_NET_RAW). It takes under half a second.
func sendAnnounce(ctx context.Context, iface string, ip netip.Addr) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("ha: %w", err)
	}
	if len(ifi.HardwareAddr) != 6 {
		return fmt.Errorf("ha: %s has no ethernet address", iface)
	}
	if ip.Is4() {
		return announceV4(ctx, ifi, ip)
	}
	return announceV6(ctx, ifi, ip)
}

func announceV4(ctx context.Context, ifi *net.Interface, ip netip.Addr) error {
	// protocol 0: nothing is received on this socket (the kernel would queue every ARP frame of the host on it); the frames carry their own ethertype. Close on exec: the
	// socket was opened with CAP_NET_RAW and a child process must not inherit it.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("ha: %w", capHint(err))
	}
	defer func() { _ = syscall.Close(fd) }()
	to := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ARP), Ifindex: ifi.Index, Halen: 6}
	copy(to.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	var errs []error
	for round := 0; round < 2; round++ {
		for _, reply := range []bool{false, true} {
			f, err := ARPFrame(ifi.HardwareAddr, ip, reply)
			if err != nil {
				return err
			}
			if len(f) < 60 {
				f = append(f, make([]byte, 60-len(f))...) // the shortest ethernet frame: a driver that does not pad it would drop it
			}
			if err := syscall.Sendto(fd, f, 0, to); err != nil {
				errs = append(errs, err)
			}
		}
		if round == 0 {
			if err := pause(ctx); err != nil {
				return err
			}
		}
	}
	if len(errs) == 4 {
		return fmt.Errorf("ha: no gratuitous ARP could be sent: %w", capHint(errs[0]))
	}
	return nil
}

func announceV6(ctx context.Context, ifi *net.Interface, ip netip.Addr) error {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
	if err != nil {
		return fmt.Errorf("ha: %w", capHint(err))
	}
	defer func() { _ = syscall.Close(fd) }()
	for _, o := range []struct{ level, name, val int }{
		{syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, 255}, // the receivers accept only a hop limit of 255: the message did not cross a router
		{syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 255},
		{syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, ifi.Index},
		{syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 0},
	} {
		if err := syscall.SetsockoptInt(fd, o.level, o.name, o.val); err != nil {
			return fmt.Errorf("ha: %w", err)
		}
	}
	src := &syscall.SockaddrInet6{}
	copy(src.Addr[:], ip.AsSlice())
	if err := syscall.Bind(fd, src); err != nil { // the advertisement comes from the address it is about
		return fmt.Errorf("ha: %w", err)
	}
	p, err := NAPacket(ifi.HardwareAddr, ip)
	if err != nil {
		return err
	}
	to := &syscall.SockaddrInet6{ZoneId: uint32(ifi.Index)} //nolint:gosec // an interface index
	copy(to.Addr[:], netip.MustParseAddr("ff02::1").AsSlice())
	var last error
	sent := 0
	for round := 0; round < 2; round++ {
		if err := syscall.Sendto(fd, p, 0, to); err != nil {
			last = err
		} else {
			sent++
		}
		if round == 0 {
			if err := pause(ctx); err != nil {
				return err
			}
		}
	}
	if sent == 0 {
		return errors.Join(errors.New("ha: no neighbour advertisement could be sent"), capHint(last))
	}
	return nil
}

// pause waits between the two rounds, and ends at once when the context does.
func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(100 * time.Millisecond):
		return nil
	}
}

// capHint names the capability that is missing when a raw socket is refused.
func capHint(err error) error {
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return fmt.Errorf("%w (the service needs CAP_NET_RAW)", err)
	}
	return err
}
