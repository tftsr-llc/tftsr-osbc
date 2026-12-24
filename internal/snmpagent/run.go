// SPDX-License-Identifier: AGPL-3.0-only

package snmpagent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

// Options are the paths and times of a run; the zero values of the times are the usual ones.
type Options struct {
	Config                Config
	Engine, State, Status string
	Root                  string // "/" but in the tests
	Synced                func() bool
	Every, Retry          time.Duration
	Logf                  func(string, ...any)
}

// service is a running agent.
type service struct {
	o       Options
	agent   *snmpv3.Agent
	sources []netip.Prefix
	start   time.Time
	id      []byte
	boots   uint32
	tree    atomic.Pointer[snmpv3.Tree]
	refused atomic.Uint64
	cpu     *CPUTime
	links   []Link

	mu    sync.Mutex
	bound map[string]string // the address, and the error of the last try to listen on it ("" while it listens)
}

// Run answers until ctx ends.
func Run(ctx context.Context, o Options) error {
	if o.Every == 0 {
		o.Every = 5 * time.Second
	}
	if o.Retry == 0 {
		o.Retry = 3 * time.Second
	}
	if err := o.Config.check(); err != nil {
		return err
	}
	id, boots, said, err := startEngine(o.Engine, machineOf(o.Root))
	if err != nil {
		return err
	}
	if said != "" {
		o.Logf("%s", said)
	}
	s := &service{o: o, id: id, boots: boots, start: time.Now(), bound: map[string]string{}}
	for _, p := range o.Config.Sources {
		x, err := netip.ParsePrefix(p)
		if err != nil {
			return err
		}
		s.sources = append(s.sources, x)
	}
	var users []snmpv3.AgentUser
	for _, u := range o.Config.Users {
		users = append(users, snmpv3.AgentUser{Name: u.Name, Auth: snmpv3.Auth(u.Auth), AuthPass: []byte(u.AuthPassword), PrivPass: []byte(u.PrivPassword)})
	}
	s.o.Config.Users = nil // only the keys are needed from here on
	if s.agent, err = snmpv3.NewAgent(snmpv3.AgentConfig{EngineID: id, Boots: boots, Start: s.start, Users: users, View: s.tree.Load}); err != nil {
		return err
	}
	o.Logf("engine ID %s, start number %d", hex.EncodeToString(id), boots)
	if err := s.refresh(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	all := slices.Clone(o.Config.Listen)
	if o.Config.Shared != "" {
		all = append(all, o.Config.Shared)
	}
	for _, a := range all {
		wg.Go(func() { s.listen(ctx, a) })
	}
	t := time.NewTicker(o.Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-t.C:
		}
		if err := s.refresh(); err != nil {
			o.Logf("%v", err)
		}
	}
}

// refresh reads the host and the snapshot, makes the tree the requests are answered from, and publishes the status. It runs at a fixed pace, whoever asks.
func (s *service) refresh() error {
	now := time.Now()
	h := ReadHost(s.o.Root)
	h.Links = steady(s.links, h.Links)
	if s.o.Synced != nil {
		b := s.o.Synced()
		h.Synced = &b
	}
	var snap *Snapshot
	if x, err := ReadSnapshot(s.o.State); err == nil {
		snap = &x
	}
	c := s.agent.Counters()
	name, _ := os.Hostname()
	t, err := Build(Engine{ID: s.id, Boots: s.boots, Time: s.agent.Time(now), Up: now.Sub(s.start), Name: name, Contact: s.o.Config.Contact, Location: s.o.Config.Location, Counters: c,
		MaxMessageSize: snmpv3.MaxRequest}, h, s.cpu, snap, now)
	if err != nil {
		return fmt.Errorf("the values were not renewed: %w", err)
	}
	s.cpu = h.CPU
	if h.LinksOK {
		s.links = h.Links
	}
	s.tree.Store(t)
	st := Status{Version: fileVersion, Time: now, MissingUsers: s.o.Config.Missing, EngineID: hex.EncodeToString(s.id), Boots: s.boots, Answered: c.Answered, Refused: c.Refused + s.refused.Load(),
		BadAuth: c.UnknownUserNames + c.WrongDigests + c.UnsupportedSecLevels + c.Decryption, Limited: c.Limited, Dropped: c.Malformed + c.BadVersions + c.Replayed}
	here := addresses(s.o.Root)
	s.mu.Lock()
	st.Listening, st.Failed = listens(s.bound, s.o.Config.Shared, here)
	s.mu.Unlock()
	if err := writeJSON(s.o.Status, st, 0o644, false); err != nil {
		return fmt.Errorf("the status was not published: %w", err)
	}
	return nil
}

// listens gives the addresses that are listened on, and those that should be and are not with the reason. The shared address is with the other node when it is not here.
func listens(bound map[string]string, shared string, here hostAddresses) (listening, failed []string) {
	listening = []string{}
	for a, e := range bound {
		if e == "" && here.known && !here.has(a) {
			e = "this node does not have the address"
		}
		if e == "" {
			listening = append(listening, a)
		} else if a != shared {
			failed = append(failed, a+": "+e)
		}
	}
	sort.Strings(listening)
	sort.Strings(failed)
	return listening, failed
}

// listen answers on one address. An address that is not there (yet, or because the other node of the pair has it) is tried again.
func (s *service) listen(ctx context.Context, addr string) {
	target := net.JoinHostPort(addr, fmt.Sprint(s.o.Config.Port))
	for {
		pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", target)
		said := ""
		if err != nil {
			said = reason(err)
		}
		s.mu.Lock()
		changed := s.bound[addr] != said || said == ""
		s.bound[addr] = said
		s.mu.Unlock()
		if err != nil {
			if changed && addr != s.o.Config.Shared {
				s.o.Logf("cannot listen on %s: %s", target, said)
			}
		} else {
			s.o.Logf("listening on %s", target)
			s.serve(ctx, pc.(*net.UDPConn)) //nolint:forcetypeassert // a udp listener
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.o.Retry):
		}
	}
}

func reason(err error) string {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		return oe.Err.Error()
	}
	return err.Error()
}

func (s *service) serve(ctx context.Context, c *net.UDPConn) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	defer func() { _ = c.Close() }()
	buf := make([]byte, snmpv3.MaxRequest+1) // a longer message is cut, and refused for its length
	fails := 0
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if fails++; ctx.Err() != nil || fails > 100 { // an error of one datagram (a refused answer) is not the end of the socket
				return
			}
			continue
		}
		fails = 0
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if !s.allowed(from.Addr()) {
			s.refused.Add(1)
			continue
		}
		if out := s.agent.Handle(buf[:n], from, time.Now()); out != nil {
			_, _ = c.WriteToUDPAddrPort(out, from)
		}
	}
}

// allowed is the list of the configuration once more: the firewall has it too.
func (s *service) allowed(a netip.Addr) bool {
	return slices.ContainsFunc(s.sources, func(p netip.Prefix) bool { return p.Contains(a) })
}
