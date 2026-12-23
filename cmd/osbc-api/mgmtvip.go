// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The management address of a pair (ha.management_vip) is held by the active node, and the management service must answer on it there: a second listener, on the
// address of the running configuration and the port of -listen, with the certificate and the access list of the first. The host binds an address it does not hold
// (net.ipv4.ip_nonlocal_bind, which the image sets), so the listener of a standby exists but receives nothing: the standby does not hold the address, and nothing is
// routed to it.

// managementVIPAddr is the "ADDRESS:PORT" the second listener serves: the management address of the running configuration with the port, or "" when there is no
// running configuration, no pair or no such address in it.
func managementVIPAddr(running func() (config.Config, bool), port string) string {
	c, ok := running()
	if !ok || c.HA == nil || c.HA.ManagementVIP == "" {
		return ""
	}
	p, err := netip.ParsePrefix(c.HA.ManagementVIP)
	if err != nil || p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() || p.Addr().Zone() != "" {
		return ""
	}
	return net.JoinHostPort(p.Addr().Unmap().String(), port)
}

// vipWatch is what the watcher of the management address needs: where the running configuration is, the port, how often to look, how to listen, how to serve (it
// returns when ctx ends or the listener fails) and where to log.
type vipWatch struct {
	Running func() (config.Config, bool)
	Port    string
	Every   time.Duration
	Listen  func(ctx context.Context, addr string) (net.Listener, error)
	Serve   func(ctx context.Context, ln net.Listener) error
	Logf    func(format string, a ...any)
	// Named, if set, is called with the address when a listener starts on it (the certificate check).
	Named func(addr string)
}

// watchManagementVIP keeps one listener on the management address of the running configuration until ctx ends: it starts one when the configuration has an address,
// moves it when the address changes and ends it when the address is gone. A listener that cannot be made (the address is not usable yet) is tried again at the
// next look, and the failure is logged once for as long as it lasts.
func watchManagementVIP(ctx context.Context, w vipWatch) {
	var (
		current string
		stop    context.CancelFunc
		wg      sync.WaitGroup
		failed  string      // the address a failure was logged for
		dead    atomic.Bool // the listener ended by itself: it is made again at the next look
	)
	end := func() {
		if stop != nil {
			stop()
			stop = nil
		}
		wg.Wait()
		current = ""
		dead.Store(false)
	}
	defer end()
	tick := time.NewTicker(w.Every)
	defer tick.Stop()
	for {
		want := managementVIPAddr(w.Running, w.Port)
		if want != current || dead.Load() {
			end()
			if want != "" {
				ln, err := w.Listen(ctx, want)
				switch {
				case err != nil:
					if failed != want {
						failed = want
						w.Logf("the management address %s could not be listened on (it is tried again): %v", want, err)
					}
				default:
					failed = ""
					current = want
					if w.Named != nil {
						w.Named(want)
					}
					sctx, cancel := context.WithCancel(ctx)
					stop = cancel
					wg.Add(1)
					go func() {
						defer wg.Done()
						if err := w.Serve(sctx, ln); sctx.Err() == nil {
							w.Logf("the listener on the management address %s ended (it is made again): %v", want, err)
							dead.Store(true)
						}
					}()
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// unnamedManagementVIP gives, at each call, the management address of the running configuration when the certificate in use does not name it, and "" otherwise.
func unnamedManagementVIP(running func() (config.Config, bool), cert tls.Certificate) func() string {
	return func() string {
		h, _, err := net.SplitHostPort(managementVIPAddr(running, "0"))
		if err != nil || certNamesAddress(cert, h) {
			return ""
		}
		return h
	}
}

// certNamesAddress says whether the certificate is valid for the address (an IP address in its names).
func certNamesAddress(c tls.Certificate, addr string) bool {
	if len(c.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return false
	}
	return leaf.VerifyHostname(addr) == nil
}
