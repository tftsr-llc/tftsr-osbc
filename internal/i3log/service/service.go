// SPDX-License-Identifier: AGPL-3.0-only

// Package service is the body of osbc-i3log, the NENA i3 logging service (docs/I3-LOGGING.md): it takes the copies of SIP messages the signalling service
// sends it, turns them into LogEvents and hands them to the spool, which delivers them to the Logging Services.
package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/capture"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/spool"
)

// Submitter takes an event without blocking the caller for long (the spool).
type Submitter interface {
	Submit(*i3log.Event) bool
}

// Counters counts what arrived.
type Counters struct {
	Received  atomic.Uint64 // datagrams
	Submitted atomic.Uint64 // events handed to the spool
	NotMarked atomic.Uint64 // HEP copies that are not for i3 logging
	Malformed atomic.Uint64 // datagrams that are not a usable copy
	Rejected  atomic.Uint64 // copies no event could be built from
	Dropped   atomic.Uint64 // events the spool did not take
}

// maxDatagram is the largest datagram there is: a copy is never cut off.
const maxDatagram = 65535

// drainFor is how long a stopping service goes on reading what was queued.
const drainFor = 500 * time.Millisecond

// Receive reads copies from conn until ctx ends (nil) or conn cannot be read. It never waits for a Logging Service or a disk: the spool takes an event
// into memory or drops it.
func Receive(ctx context.Context, conn net.PacketConn, to Submitter, elementID, agencyID string, n *Counters) error {
	// once the context has ended, what is already queued on the socket is still read (a socket unit throws it away when the process has gone), for
	// drainFor at most
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now().Add(drainFor)) })
	defer stop()
	buf := make([]byte, maxDatagram)
	for {
		l, _, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("reading the copies: %w", err)
		}
		n.Received.Add(1)
		handle(buf[:l], to, elementID, agencyID, n)
	}
}

// handle counts one datagram and hands its event on.
func handle(b []byte, to Submitter, elementID, agencyID string, n *Counters) {
	if len(b) > 0 && b[0] == '{' {
		handleEvent(b, to, elementID, agencyID, n)
		return
	}
	m, err := capture.Decode(b)
	switch {
	case errors.Is(err, capture.ErrNotOurs):
		n.NotMarked.Add(1)
		return
	case err != nil:
		n.Malformed.Add(1)
		return
	}
	e, err := m.Event(elementID, agencyID)
	switch {
	case err != nil:
		n.Rejected.Add(1)
	case to.Submit(e):
		n.Submitted.Add(1)
	default:
		n.Dropped.Add(1)
	}
}

// handleEvent takes an event the LoST sidecar made (only it and the signalling service may send here): a LoST query or answer under this element's and
// agency's names, nothing else.
func handleEvent(b []byte, to Submitter, elementID, agencyID string, n *Counters) {
	e, err := i3log.EventFromPayload(b)
	var own struct{ ElementID, AgencyID string }
	switch {
	case err != nil || (e.Type() != i3log.LostQuery && e.Type() != i3log.LostResponse),
		json.Unmarshal(b, &own) != nil || own.ElementID != elementID || own.AgencyID != agencyID:
		n.Malformed.Add(1)
	case to.Submit(e):
		n.Submitted.Add(1)
	default:
		n.Dropped.Add(1)
	}
}

// Settings is what the service is made of, from a configuration.
type Settings struct {
	ElementID, AgencyID string
	Spool               spool.Options
	Servers             []i3log.ClientConfig // in the order of the spool's queues
	Names               []string             // what the status calls each server
}

// Load makes the settings from the i3_logging section of c, which has been validated. The files of the TLS context and of the signing key are read from
// tlsDir by their base names.
func Load(c config.Config, tlsDir, spoolDir string) (Settings, error) {
	l := c.I3Logging
	if l == nil {
		return Settings{}, errors.New("the configuration has no i3_logging section")
	}
	here := func(p string) string { return filepath.Join(tlsDir, filepath.Base(p)) }
	out := Settings{ElementID: strings.ToLower(l.ElementID), AgencyID: l.AgencyID,
		Spool: spool.Options{Dir: spoolDir, MaxBytes: int64(l.SpoolMB()) << 20, MaxAge: l.MaxAge()}}
	base := i3log.ClientConfig{InsecureHTTP: l.InsecureHTTP, RequireSigned: l.Signing.EffectiveMode() == config.I3SignRequire}
	if i := slices.IndexFunc(c.TLSContexts, func(t config.TLSContext) bool { return t.Name == l.TLSContext }); l.TLSContext != "" && i >= 0 {
		tc := c.TLSContexts[i]
		ca, err := i3log.ReadKeyFile(here(tc.CAFile), false)
		if err != nil {
			return Settings{}, fmt.Errorf("ca_file: %w", err)
		}
		base.RootCAs = x509.NewCertPool()
		if !base.RootCAs.AppendCertsFromPEM(ca) {
			return Settings{}, errors.New("ca_file holds no certificate")
		}
		if tc.HasIdentity() {
			cert, err := i3log.ReadKeyFile(here(tc.CertificateFile), false)
			if err != nil {
				return Settings{}, fmt.Errorf("certificate_file: %w", err)
			}
			key, err := i3log.ReadKeyFile(here(tc.PrivateKeyFile), true)
			if err != nil {
				return Settings{}, fmt.Errorf("private_key_file: %w", err)
			}
			pair, err := tls.X509KeyPair(cert, key)
			if err != nil {
				return Settings{}, fmt.Errorf("the client certificate and key: %w", err)
			}
			base.ClientCertificate = &pair
		}
	}
	if l.Signing.Key != "" && l.Signing.EffectiveMode() != config.I3SignNone {
		signer, err := i3log.LoadSigner(i3log.SignerConfig{KeyFile: here(l.Signing.Key), ChainFile: here(l.Signing.Cert)})
		if err != nil {
			return Settings{}, fmt.Errorf("signing: %w", err)
		}
		base.Signer = signer
	}
	for i, s := range l.Servers {
		client := base
		client.BaseURL = s.URL
		name := s.Name
		if name == "" {
			name = fmt.Sprintf("server%d", i+1)
		}
		out.Spool.Servers = append(out.Spool.Servers, s.URL)
		out.Servers = append(out.Servers, client)
		out.Names = append(out.Names, name)
	}
	return out, nil
}

// Status is what the service writes for the alarms and for an operator. It holds no event content.
type Status struct {
	Updated   time.Time `json:"updated"`
	Received  uint64    `json:"received"`
	Submitted uint64    `json:"submitted"`
	NotMarked uint64    `json:"not_marked"`
	Malformed uint64    `json:"malformed"`
	Rejected  uint64    `json:"rejected"`
	Dropped   uint64    `json:"dropped"`
	// Lost counts the events the spool dropped, for whatever reason, since the service started.
	Lost uint64 `json:"lost"`
	// Overflow: the spool or its intake was full and an event was lost; LostCritical: one that is not a SIP or media event.
	Overflow     bool                 `json:"overflow"`
	LostCritical bool                 `json:"lost_critical"`
	SpoolBytes   int64                `json:"spool_bytes"`
	SpoolBudget  int64                `json:"spool_budget"`
	Servers      []spool.ServerHealth `json:"servers"`
}

// Run serves until ctx ends: copies from conn go to a spool, one sender a server delivers them to the targets (in the order of s.Spool.Servers), and the
// status is written to statusPath every interval.
func Run(ctx context.Context, conn net.PacketConn, s Settings, targets []spool.Target, statusPath string, interval time.Duration) (err error) {
	sp, err := spool.Open(s.Spool)
	if err != nil {
		return err
	}
	// closed last: the receiver has stopped submitting and the senders have stopped taking
	defer func() { err = errors.Join(err, sp.Close()) }()
	sender, err := spool.NewSender(sp, targets, spool.SenderOptions{})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var n Counters
	var wg sync.WaitGroup
	write := func() error {
		st := sp.Stats()
		var lost uint64
		for _, byType := range st.Drops {
			for _, v := range byType {
				lost += v
			}
		}
		return writeStatus(statusPath, Status{Updated: time.Now(), Received: n.Received.Load(), Submitted: n.Submitted.Load(), NotMarked: n.NotMarked.Load(),
			Malformed: n.Malformed.Load(), Rejected: n.Rejected.Load(), Dropped: n.Dropped.Load(), Lost: lost, Overflow: st.Overflow, LostCritical: st.LostCritical,
			SpoolBytes: st.Used, SpoolBudget: st.Budget, Servers: sender.Health()})
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		sender.Run(ctx)
	}()
	go func() {
		defer wg.Done()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			// a status that cannot be written stops nothing: the reader sees that it is old
			_ = write()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	err = Receive(ctx, conn, sp, s.ElementID, s.AgencyID, &n)
	cancel()
	wg.Wait()
	return err
}

// writeStatus replaces the file in one step. Anyone on the host may read it (counts and server names only): the management service raises its alarms
// from it and is not in this service's group, which can read the signing key.
func writeStatus(path string, s Status) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".status-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // nothing to remove once it has been renamed
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Chmod(0o644), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
