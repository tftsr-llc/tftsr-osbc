// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sync"
	"time"
)

// VIP is one virtual address of the pair: the address with the prefix of its network (as in the configuration), on the interface of the service link.
type VIP struct {
	Iface  string
	Prefix netip.Prefix
}

// Net is what holds an address on the machine: query, add, remove, and tell the network that the address has moved (a gratuitous ARP for IPv4, an unsolicited
// neighbour advertisement for IPv6).
type Net interface {
	Has(ctx context.Context, iface string, p netip.Prefix) (bool, error)
	Add(ctx context.Context, iface string, p netip.Prefix) error
	Remove(ctx context.Context, iface string, p netip.Prefix) error
	Announce(ctx context.Context, iface string, a netip.Addr) error
}

// Holder holds the virtual addresses of the pair for the active node. Only the service that acts on the arbiter calls it: Take on Promote (after the fence), Release
// on Demote. Both are safe to call again, and they never run at the same time (a Release waits for a Take that is going; every command has its own time limit, so
// the wait is bounded). The caller's duties, because the addresses outlive the process: Release before it joins the pair when it starts (a failure is not ready),
// again when it stops (a stop hook that removes the configured addresses covers a crash), and Release on a standby whenever Present says an address is there; an
// active node whose Held says one is gone Takes again (a network manager may have changed the interface).
type Holder struct {
	VIPs []VIP
	Net  Net
	mu   sync.Mutex
}

// ErrAnnounce is a failed announcement: the addresses are held, the network has not been told. It is not a failed Take, and the caller does not give the role up
// for it; it tries the announcement again.
var ErrAnnounce = errors.New("ha: the announcement of a virtual address failed")

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)

func (h *Holder) check() error {
	if h.Net == nil || len(h.VIPs) == 0 {
		return errors.New("ha: the holder needs addresses and a way to hold them")
	}
	seen := map[netip.Addr]bool{}
	for _, v := range h.VIPs {
		a := v.Prefix.Addr()
		switch {
		case !ifaceRe.MatchString(v.Iface):
			return fmt.Errorf("ha: %q is not an interface name (the name of the link as the kernel has it: no @ or : in it)", v.Iface)
		case !v.Prefix.IsValid() || a.Zone() != "":
			return errors.New("ha: a virtual address is not a valid address with a prefix")
		case a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.Is4In6():
			return fmt.Errorf("ha: %s cannot be a virtual address", v.Prefix)
		case a.Is6() && isV4Compat(a):
			return fmt.Errorf("ha: %s is in the deprecated IPv4-compatible range (::/96)", v.Prefix)
		case a.Is4() && v.Prefix.Bits() < 8, a.Is6() && v.Prefix.Bits() < 48:
			return fmt.Errorf("ha: %s has a prefix so short that it would route the world over this link", v.Prefix)
		case v.Prefix.Masked().Addr() == a && v.Prefix.Bits() < a.BitLen()-1:
			return fmt.Errorf("ha: %s is the address of the network, not a host", v.Prefix)
		case a.Is4() && v.Prefix.Bits() < 31 && isBroadcast(v.Prefix):
			return fmt.Errorf("ha: %s is the broadcast address of its network", v.Prefix)
		case seen[a]:
			return fmt.Errorf("ha: %s is listed twice", a)
		}
		seen[a] = true
	}
	return nil
}

func isV4Compat(a netip.Addr) bool {
	b := a.As16()
	for _, x := range b[:12] {
		if x != 0 {
			return false
		}
	}
	return true
}

func isBroadcast(p netip.Prefix) bool {
	a4 := p.Addr().As4()
	host := 32 - p.Bits()
	n := uint32(a4[0])<<24 | uint32(a4[1])<<16 | uint32(a4[2])<<8 | uint32(a4[3])
	mask := uint32(1)<<host - 1
	return n&mask == mask
}

// rollbackTime is the time a rollback is given on a context of its own.
const rollbackTime = 10 * time.Second

// Take adds the addresses that are not there, and then, once every one is on, announces all of them (also one that was there: a switch may have forgotten where it
// is). If an address cannot be added, the ones this call added are removed again, on a context of their own (the failure may be that the caller's ran out), and
// nothing is announced: the node never holds half of the pair, and a switch never learns an address that is then taken away. A failed announcement is an
// ErrAnnounce: the address is kept, the node is active and must hold it.
func (h *Holder) Take(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.check(); err != nil {
		return err
	}
	var added []VIP
	fail := func(err error) error {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTime)
		defer cancel()
		var errs []error
		for _, v := range added {
			if rerr := h.Net.Remove(rctx, v.Iface, v.Prefix); rerr != nil {
				errs = append(errs, fmt.Errorf("ha: the rollback of %s: %w", v.Prefix, rerr))
			}
		}
		return errors.Join(append([]error{err}, errs...)...)
	}
	for _, v := range h.VIPs {
		has, err := h.Net.Has(ctx, v.Iface, v.Prefix)
		if err != nil {
			return fail(fmt.Errorf("ha: %s on %s: %w", v.Prefix, v.Iface, err))
		}
		if has {
			continue
		}
		if err := h.Net.Add(ctx, v.Iface, v.Prefix); err != nil {
			return fail(fmt.Errorf("ha: add %s on %s: %w", v.Prefix, v.Iface, err))
		}
		added = append(added, v)
	}
	var errs []error
	for _, v := range h.VIPs {
		if err := h.Net.Announce(ctx, v.Iface, v.Prefix.Addr()); err != nil {
			errs = append(errs, fmt.Errorf("%w: %s on %s: %w", ErrAnnounce, v.Prefix.Addr(), v.Iface, err))
		}
	}
	return errors.Join(errs...)
}

// Release removes the addresses that are there; it goes on after a failure and returns what failed.
func (h *Holder) Release(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.check(); err != nil {
		return err
	}
	var errs []error
	for _, v := range h.VIPs {
		has, err := h.Net.Has(ctx, v.Iface, v.Prefix)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if has {
			if err := h.Net.Remove(ctx, v.Iface, v.Prefix); err != nil {
				errs = append(errs, fmt.Errorf("ha: remove %s on %s: %w", v.Prefix, v.Iface, err))
			}
		}
	}
	return errors.Join(errs...)
}

// Held says whether every address is on its interface; a query that fails is an error, not a no.
func (h *Holder) Held(ctx context.Context) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.check(); err != nil {
		return false, err
	}
	for _, v := range h.VIPs {
		has, err := h.Net.Has(ctx, v.Iface, v.Prefix)
		if err != nil {
			return false, err
		}
		if !has {
			return false, nil
		}
	}
	return true, nil
}

// Present says how many of the addresses are on their interfaces and how many there are: a node that holds some and not all (a rollback or a release that failed
// half way) is neither a holder nor clean, and a query that fails is an error, not a count.
func (h *Holder) Present(ctx context.Context) (have, total int, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.check(); err != nil {
		return 0, 0, err
	}
	for _, v := range h.VIPs {
		has, err := h.Net.Has(ctx, v.Iface, v.Prefix)
		if err != nil {
			return 0, 0, err
		}
		if has {
			have++
		}
	}
	return have, len(h.VIPs), nil
}
