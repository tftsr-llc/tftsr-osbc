// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// HeartbeatPort is the UDP port of the heartbeats, on both paths. A node binds it to its own address on each path; the peer's address and this port are where it
// sends.
const HeartbeatPort = config.HAHeartbeatPort

// Wiring is what the service of a node needs from the machine it runs on. Everything but Key, Epoch, Alarms and Logf has a real default (fill), so that a test can
// put loopback sockets and fakes in their place.
type Wiring struct {
	Key     []byte // the shared key of the pair
	Epoch   uint64 // this process's boot epoch (NextStoredEpoch)
	Now     func() time.Time
	Listen  func(netip.AddrPort) (*net.UDPConn, error) // binds a socket to the address and port
	Net     Net                                        // the addresses of the machine
	Gateway func(ctx context.Context) bool             // whether the upstream gateway answers
	Alarms  Alarms
	Logf    func(format string, args ...any)
	// Fence powers the peer off; nil makes the Fencer of the runtime's fence section (nil with no such section).
	Fence func(ctx context.Context) error
	// Relay, when set, makes the replication relay (relay.go) of the node run with the service.
	Relay *RelaySetup
	// Control, when set, makes the socket of the operator's commands (control.go) run with the service.
	Control *ControlSetup
	// RuntimePath, when set, is the file the runtime was read from: the service watches it and ends with ErrSettingsChanged to start again on a change.
	RuntimePath string
	// RecordPath, when set, is the file that remembers that the two nodes of the pair have heard each other (heard.go).
	RecordPath string
	// ActivePath, when set, is the file in which the active node notes that it is active, for its next start (firstfence.go).
	ActivePath string
	// CrashPath, when set, is the file that says whether the service before this one ended in order (crash.go).
	CrashPath string
	// OffPath, when set, is the file that remembers over a crash that the peer was confirmed off (peeroff.go). It needs CrashPath.
	OffPath string
	// Uptime is how long the machine runs, for the age of the note at OffPath.
	Uptime func() (time.Duration, error)
	// Boot is the id of this start of the machine, for the notes that count for this start only.
	Boot string
}

// fill puts the real thing where the wiring has nothing.
func (w *Wiring) fill(rt Runtime) {
	if w.Now == nil {
		w.Now = time.Now
	}
	if w.Net == nil {
		w.Net = &IPNet{}
	}
	if w.Gateway == nil {
		g := &ICMPGateway{Addr: rt.Gateway, Timeout: probeTimeout(rt)}
		w.Gateway = g.Reachable
	}
	if w.Listen == nil {
		w.Listen = listenUDP
	}
	if w.Uptime == nil {
		w.Uptime = func() (time.Duration, error) { return uptimeOf(uptimeFile) }
	}
	if w.Boot == "" {
		w.Boot = bootID()
	}
}

// probeTimeout is the time the gateway probe may take: less than a heartbeat interval (and 900 ms at most), so that a gateway that does not answer does not slow the
// decisions of the node below the cadence its peer's hand-over and take-over timing rely on.
func probeTimeout(rt Runtime) time.Duration {
	d := rt.Heartbeat() * 8 / 10
	if d > 900*time.Millisecond {
		d = 900 * time.Millisecond
	}
	return d
}

// reporter turns the reports of the heartbeat runner into log lines: the same line is not written twice within a minute (a flood of foreign packets is one line),
// and at most 16 different lines are kept in mind.
func reporter(logf func(string, ...any), now func() time.Time) func(kind string, p Path, err error) {
	rl := &rateLog{logf: logf, now: now}
	var mu sync.Mutex // the senders and the receivers of both paths report at once
	return func(kind string, p Path, err error) {
		path := "link"
		if p == PathSecond {
			path = "second"
		}
		mu.Lock()
		defer mu.Unlock()
		rl.err(fmt.Errorf("heartbeat %s on the %s path: %w", kind, path, err))
	}
}

func listenUDP(a netip.AddrPort) (*net.UDPConn, error) {
	network := "udp4"
	if a.Addr().Is6() {
		network = "udp6"
	}
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), network, a.String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

type closers []io.Closer

func (c closers) Close() error {
	var first error
	for _, x := range c {
		if err := x.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// relayLeftovers asks the media relay of this node about sessions without a call record that carry audio; show is `systemctl` with these arguments. A
// relay whose unit is down carries none (as sigstatus.LeftoverAudio). The service has no way to the signalling service, so the dialogs are the published
// listing (publishedDialogs), and every session counts as one without when that cannot be taken.
func relayLeftovers(ctx context.Context, addr, dialogsFile string, now time.Time, show func(args ...string) ([]byte, error)) relay.Leftovers {
	out, err := show("show", "rtpengine", "-p", "ActiveState")
	if state := strings.TrimSpace(string(out)); err == nil && (state == "ActiveState=inactive" || state == "ActiveState=failed") {
		return relay.Leftovers{}
	}
	c := &relay.Client{Addr: addr, TCP: true}
	defer func() { _ = c.Close() }()
	return relay.CountLeftoversListed(ctx, c, func(context.Context) (map[string]bool, time.Time, error) {
		return publishedDialogs(dialogsFile, now, show)
	}, now)
}

// publishedDialogs is the listing of the dialogs that is published every 30 s and accepted up to sigstatus.MaxDialogsAge (90 s) old, with when it was
// made. It is taken only while the signalling service that made it still runs: after a restart it names dialogs that are gone.
func publishedDialogs(path string, now time.Time, show func(args ...string) ([]byte, error)) (map[string]bool, time.Time, error) {
	d, err := sigstatus.ReadDialogs(path, now)
	if err != nil {
		return nil, time.Time{}, err
	}
	out, err := show("show", "kamailio", "--timestamp=unix", "-p", "ActiveState", "-p", "ActiveEnterTimestamp")
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("ha: it is not known whether the signalling service runs: %w", err)
	}
	state, since := "", int64(0)
	for _, line := range strings.Split(string(out), "\n") {
		switch k, v, _ := strings.Cut(strings.TrimSpace(line), "="); k {
		case "ActiveState":
			state = v
		case "ActiveEnterTimestamp":
			since, _ = strconv.ParseInt(strings.TrimPrefix(v, "@"), 10, 64)
		}
	}
	// the start is given in whole seconds: one in the second of the listing may have come after it
	if (state != "active" && state != "reloading") || since <= 0 || since >= d.Time.Unix() {
		return nil, time.Time{}, errors.New("ha: the signalling service is not the one that made the listing of the dialogs")
	}
	held := make(map[string]bool, len(d.CallIDs))
	for _, id := range d.CallIDs {
		held[id] = true
	}
	return held, d.Time, nil
}

// Assemble makes the service of a node from its runtime: the tracker (key and epoch), the two heartbeat sockets, the holder of the virtual addresses, the fencer
// and the node. The sockets are the closer's to close, after the service has ended. A socket that cannot be bound closes the ones that were.
func Assemble(rt Runtime, w Wiring) (*Service, io.Closer, error) {
	if err := rt.check(); err != nil {
		return nil, nil, err
	}
	w.fill(rt)
	if len(w.Key) != KeySize || w.Epoch == 0 || w.Alarms == nil || w.Logf == nil {
		return nil, nil, errors.New("ha: the service needs the key of the pair, an epoch, an alarm engine and a log")
	}
	tr, err := NewTracker(rt.NodeID, w.Key, w.Epoch, rt.Dead())
	if err != nil {
		return nil, nil, err
	}
	var cs closers
	bind := func(a netip.Addr) (*net.UDPConn, error) {
		c, err := w.Listen(netip.AddrPortFrom(a, HeartbeatPort))
		if err != nil {
			_ = cs.Close()
			return nil, err
		}
		cs = append(cs, c)
		return c, nil
	}
	link, err := bind(rt.Link.Local)
	if err != nil {
		return nil, nil, err
	}
	second, err := bind(rt.Second.Local)
	if err != nil {
		return nil, nil, err
	}
	fence := w.Fence
	if fence == nil && rt.Fence != nil {
		fence = FenceFor(rt.Fence)
	}
	n := &Node{
		ID: rt.NodeID, PeerID: 3 - rt.NodeID, Peers: tr, VIP: &Holder{VIPs: rt.HolderVIPs(), Net: w.Net}, Alarms: w.Alarms, Fence: fence, Policy: rt.Policy,
		Gateway: w.Gateway, Now: w.Now, Dead: rt.Dead(), HoldDownFor: rt.Dead(), Quiesced: QuiesceRecord(DefaultQuiesceRecord, 0),
		CallsUp: func() (int, bool) {
			d, err := sigstatus.ReadDialogs(sigstatus.DialogsFile, time.Now())
			if err != nil || d.Up == nil {
				return 0, false
			}
			return *d.Up, true
		},
	}
	if w.RecordPath != "" {
		rec := OpenPairRecord(w.RecordPath, w.Key, rt)
		n.Memory = rec
		if !rec.Formed() {
			w.Logf("osbc-ha: node %d is not powered off before the two nodes have heard each other: %s", n.PeerID, rec.Why())
		}
	}
	if w.ActivePath != "" {
		n.Recent = OpenActiveNote(w.ActivePath, w.Boot, w.Now())
	}
	if w.CrashPath != "" {
		n.Crashes = OpenCrashNote(w.CrashPath, w.Boot, w.Now())
		if why := n.Crashes.Why(); why != "" {
			w.Logf("osbc-ha: it is not known how the service before this one ended, so this start counts as one after a crash: %s", why)
		}
	}
	if w.OffPath != "" {
		off := OpenOffNote(w.OffPath, w.Boot, w.Key, rt, n.Crashes != nil && n.Crashes.Crashed() && n.Crashes.Why() == "", w.Uptime)
		n.Off = off
		if why := off.Why(); why != "" {
			w.Logf("osbc-ha: the note that node %d was confirmed powered off does not count: %s", n.PeerID, why)
		}
	}
	n.Leftovers = func(ctx context.Context) relay.Leftovers {
		return relayLeftovers(ctx, rt.MediaRelayAddr(), sigstatus.DialogsFile, time.Now(), func(args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, "systemctl", args...).Output() //nolint:gosec // fixed arguments
		})
	}
	report := reporter(w.Logf, w.Now)
	r := &Runner{
		Tracker: tr, State: n.State, Interval: rt.Heartbeat(),
		Endpoints: []Endpoint{
			{Path: PathLink, Conn: link, Peer: netip.AddrPortFrom(rt.Link.Peer, HeartbeatPort)},
			{Path: PathSecond, Conn: second, Peer: netip.AddrPortFrom(rt.Second.Peer, HeartbeatPort)},
		},
		// a path that cannot send may still look alive through the echo of the other, and a packet that is refused is the sign of a host that is not the peer
		OnSendError: func(p Path, err error) { report("could not be sent", p, err) },
		OnRefused:   func(p Path, err error) { n.HeartbeatRefused(p, err); report("packet refused", p, err) },
	}
	if sf, ok := w.Alarms.(*StatusFile); ok && sf.State == nil {
		sf.State = n.State // the status file says what the node is, not only what is wrong with it
	}
	if sf, ok := w.Alarms.(*StatusFile); ok && sf.Pair == nil {
		sf.Pair = func() *PairStatus { p := n.Pair(); return &p } // and how it sees its peer
	}
	svc := &Service{Node: n, Runner: r, Tick: rt.Heartbeat(), Logf: w.Logf}
	svc.Media = NewMediaOwner(rt.MediaRelayAddr(), func() Role { return n.State().Role }, n.SetMediaOwned, w.Logf)
	if pw, err := SessionPassword(w.Key); err == nil { // the key was checked by the tracker, so this holds
		probe := &SessionProbe{Addr: netip.AddrPortFrom(rt.Link.Peer, SessionDBPort), Password: pw, Fresh: svc.Media.Push}
		svc.Sessions = probe.Probe
		svc.SessionSync = &SessionSync{Relay: &relay.Client{Addr: rt.MediaRelayAddr(), TCP: true}, Own: netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), SessionDBPort),
			Peer: probe.Addr, Password: pw, Role: svc.Media.Role, Push: svc.Media.Push, Found: n.SetSessionsMissing, PeerFound: n.SetPeerMedia, PeerCompares: n.SetPeerCompares, Kept: n.SetSessionsKept, Logf: w.Logf, Now: time.Now,
			Dialogs: func() (KnownCalls, error) {
				d, err := sigstatus.ReadDialogs(sigstatus.DialogsFile, time.Now())
				if err != nil {
					return KnownCalls{}, err
				}
				st, err := sigstatus.Read(sigstatus.DefaultFile, time.Now())
				if err != nil {
					return KnownCalls{}, err
				}
				out := KnownCalls{IDs: make(map[string]bool, len(d.CallIDs)), Since: st.KamailioSince, At: d.Time}
				for _, id := range d.CallIDs {
					out.IDs[id] = true
				}
				return out, nil
			}}
	}
	if w.RuntimePath != "" {
		svc.Settings = &Settings{Path: w.RuntimePath, Loaded: rt}
	}
	if w.Relay != nil {
		svc.Relay = &Relay{Key: w.Key, Self: rt.NodeID, PeerID: 3 - rt.NodeID, Listen: netip.AddrPortFrom(rt.Link.Local, config.HASyncPort),
			Peer: netip.AddrPortFrom(rt.Link.Peer, config.HASyncPort), Local: rt.Link.Local, OutSocket: w.Relay.OutSocket, InSocket: w.Relay.InSocket,
			APIUID: w.Relay.APIUID, Logf: w.Logf, OnSwitchRequest: n.RequestSwitchoverFromPeer, OnSwitchConfirmed: n.RequestSwitchoverFromPeerConfirmed}
	}
	if w.Control != nil {
		svc.Control = &Control{Socket: w.Control.Socket, UID: w.Control.UID, Node: n, Logf: w.Logf}
		if svc.Relay != nil {
			svc.Control.Forward, svc.Control.ForwardConfirmed = svc.Relay.AskPeerSwitch, svc.Relay.AskPeerSwitchConfirmed
		}
	}
	return svc, cs, nil
}
