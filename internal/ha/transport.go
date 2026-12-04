// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Endpoint is one heartbeat path of a node: the socket bound to this node's address on the path, and the peer's address and port on it. Only a packet that comes
// from exactly that address and port is read as a heartbeat; whatever else reaches the socket is dropped before any key is used.
type Endpoint struct {
	Path Path
	Conn *net.UDPConn
	Peer netip.AddrPort
}

// Runner sends this node's heartbeat on every path every Interval, and feeds what arrives to the Tracker. The caller binds the sockets (to the addresses of the
// links, so a heartbeat of a path can only come in on that link) and closes them.
type Runner struct {
	Tracker *Tracker
	// State and OnSendError are called from the sender of each path at once: they must be safe for concurrent use, and State must not block (a slow State delays
	// the heartbeat). Run must not be called again until the previous Run has returned, on these sockets or on any that share them.
	State     func() State
	Interval  time.Duration
	Endpoints []Endpoint
	running   atomic.Bool
	// OnRefused is told of a packet that was not taken (not from the peer's address, too big, not authentic ...); the caller counts them for an alarm. It is
	// called from the receivers of both paths at once, once per packet (a flood is one call each): it must be safe for concurrent use and cheap.
	OnRefused func(Path, error)
	// OnSendError is told when a heartbeat could not be sent on a path (the route is gone, a firewall refuses): the caller alarms on it, since the cross-path echo
	// can keep the path looking alive here while the peer does not hear it.
	OnSendError func(Path, error)
}

// MinInterval is the shortest heartbeat interval, and DeadMargin the room the dead time has beyond five intervals.
const (
	MinInterval = 50 * time.Millisecond
	DeadMargin  = 100 * time.Millisecond
)

var errSource = errors.New("ha: a packet from an address that is not the peer's")

// Run starts the senders and the receivers and returns when ctx is done and they have stopped.
func (r *Runner) Run(ctx context.Context) error {
	if !r.running.CompareAndSwap(false, true) {
		return errors.New("ha: the runner is already running")
	}
	defer r.running.Store(false)
	if r.Tracker == nil || r.State == nil || r.Interval < MinInterval || r.Interval > 10*time.Second || len(r.Endpoints) == 0 || len(r.Endpoints) > 2 {
		return errors.New("ha: the runner needs a tracker, a state, an interval of 50 ms to 10 s and one or two endpoints")
	}
	// A round trip proves a path only while the echoed heartbeat is not older than the dead time. Its honest age is up to two intervals and the trip (twice the
	// latency) and the jitter of the tick, and each lost heartbeat adds an interval: five intervals and a margin of 100 ms ride out two losses at the shortest
	// interval allowed. Beyond that a pair with a lossy link may see its peer lost on both paths now and then; widen the dead time for such a link.
	if 5*r.Interval+DeadMargin > r.Tracker.Dead() {
		return errors.New("ha: the dead time is at least five intervals and 100 ms")
	}
	var used [2]bool
	for _, e := range r.Endpoints {
		if e.Path != PathLink && e.Path != PathSecond || used[e.Path] || e.Conn == nil || e.Conn.RemoteAddr() != nil || !e.Peer.IsValid() || e.Peer.Port() == 0 || e.Peer.Addr().Is4In6() {
			return errors.New("ha: an endpoint has a path that is wrong or used twice, no socket, or no peer address and port")
		}
		for _, o := range r.Endpoints {
			if o.Path != e.Path && o.Conn == e.Conn {
				return errors.New("ha: two paths share one socket")
			}
		}
		used[e.Path] = true
	}
	refuse := r.OnRefused
	if refuse == nil {
		refuse = func(Path, error) {}
	}
	var wg sync.WaitGroup
	for _, e := range r.Endpoints {
		_ = e.Conn.SetReadDeadline(time.Time{}) // a deadline left by an earlier run, or by the caller, would make the reader spin
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, MessageSize+1) // one more than a heartbeat: a longer packet is seen as one
			for {
				n, src, err := e.Conn.ReadFromUDPAddrPort(buf)
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					if errors.Is(err, net.ErrClosed) {
						return
					}
					select { // any other error is waited out, not spun on
					case <-ctx.Done():
						return
					case <-time.After(10 * time.Millisecond):
					}
					continue
				}
				if netip.AddrPortFrom(src.Addr().Unmap().WithZone(""), src.Port()) != netip.AddrPortFrom(e.Peer.Addr().WithZone(""), e.Peer.Port()) {
					refuse(e.Path, errSource)
					continue
				}
				if n > MessageSize {
					refuse(e.Path, errors.New("ha: a packet longer than a heartbeat"))
					continue
				}
				if err := r.Tracker.Receive(e.Path, buf[:n], time.Now()); err != nil {
					refuse(e.Path, err)
				}
			}
		}()
	}
	// a read that is waiting is woken when ctx is done
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		for _, e := range r.Endpoints {
			_ = e.Conn.SetReadDeadline(time.Now())
		}
	}()
	// One sender for each path, so that a write that is stuck on one does not hold back the other; the first heartbeat goes out at once. The clock is the
	// process's own, with its monotonic reading: a wall clock that steps must not freeze or skip the time of the heartbeats.
	sendErr := r.OnSendError
	if sendErr == nil {
		sendErr = func(Path, error) {}
	}
	for _, e := range r.Endpoints {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tick := time.NewTicker(r.Interval)
			defer tick.Stop()
			for {
				_ = e.Conn.SetWriteDeadline(time.Now().Add(r.Interval))
				if _, err := e.Conn.WriteToUDPAddrPort(r.Tracker.BuildFor(e.Path, r.State(), time.Now()), e.Peer); err != nil && ctx.Err() == nil {
					sendErr(e.Path, err)
				}
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}()
	}
	<-ctx.Done()
	wg.Wait()
	return nil
}
