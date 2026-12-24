// SPDX-License-Identifier: AGPL-3.0-only

// Package auditfwd forwards the audit log to a remote collector as RFC 5424 syslog messages over TLS with octet-counting framing
// (RFC 5425), so that a copy of every record exists where the owner of this machine's disk cannot reach it. The audit log is the spool:
// the forwarder keeps the position it has sent (the sequence number and MAC of the last record) in a small private file and reads
// the next records from the log, so nothing is queued in memory, a restart loses nothing, and a collector that is away for a week is
// caught up from the log. Every record is checked against its MAC and the chain before it is sent; a log that was changed behind the
// forwarder is not forwarded past the change. The MAC and the previous MAC travel in each message, so the collector can check the
// chain itself.
//
// Syslog over TLS has no acknowledgement. A batch counts as sent when it was written and the connection was still alive a moment later
// (Settle): a collector that closes a connection with data still in flight can lose those records, and the next connection resends
// from the last position that was confirmed, so a record can arrive twice (the sequence number, in the structured data, identifies it).
package auditfwd

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
)

const (
	// DefaultBatch is how many records go out in one round, DefaultWait how long the forwarder waits for news when it is up to date
	// (a new record wakes it at once), DefaultSettle how long the connection must stay alive after a batch for it to count as sent.
	DefaultBatch  = 200
	DefaultWait   = 5 * time.Second
	DefaultSettle = 250 * time.Millisecond
	// DefaultAckWait is how long a batch may stay unacknowledged by the collector's TCP (where the system can tell) before it is not counted as sent.
	DefaultAckWait = 15 * time.Second
	// the retry delay doubles from Backoff up to MaxBackoff
	DefaultBackoff    = time.Second
	DefaultMaxBackoff = time.Minute
	dialTimeout       = 10 * time.Second
	writeTimeout      = 30 * time.Second
	maxState          = 4096
	appName           = "osbc-audit"
	// sdID is the structured data element's name: osbc, with the enterprise number of the product.
	sdID = "osbc@" + pen.Number
)

// Config says where the records go. Addr is host:port; the certificate of the collector must be valid for ServerName (the host of
// Addr when empty) and signed by one of the CAs in CAFile (the system's when empty): there is no way to switch the check off. CertFile and
// KeyFile are the client certificate for a collector that asks for one (the key mode 0600, owned by the service).
type Config struct {
	Addr       string
	ServerName string
	CAFile     string
	CertFile   string
	KeyFile    string
	// StateFile holds the position that was sent (0600).
	StateFile string
	// Hostname goes into every message (the machine's name when empty).
	Hostname string

	Batch      int
	Wait       time.Duration
	Settle     time.Duration
	AckWait    time.Duration
	Backoff    time.Duration
	MaxBackoff time.Duration
}

// Status is what the forwarder can say about itself.
type Status struct {
	Acked     uint64 // the newest record that was sent
	Head      uint64 // the newest record of the log, as the forwarder last saw it
	Connected bool
	LastError string // empty when the last round worked
}

// state is the position that was sent, sealed with the audit key: a position moved by hand (to hide records from the collector) does
// not verify. It names no MAC exactly when it is at the start of the log.
type state struct {
	AckedSeq uint64 `json:"acked_seq"`
	AckedMAC string `json:"acked_mac"`
	Chk      string `json:"chk"`
}

const stateLabel = "forward-position"

func seal(l *audit.Log, seq uint64, mac string) string {
	return l.Sign(stateLabel, strconv.FormatUint(seq, 10), mac)
}

// Position reads the position the forwarder saved in path, checking its seal with the audit key: the newest record that was sent. ok is false when
// there is no state file (nothing was sent). It is for a host command that must not remove records that were never forwarded.
func Position(path string, key []byte) (seq uint64, ok bool, err error) {
	s, err := readState(path, func(seq uint64, mac string) string {
		return audit.SignWith(key, stateLabel, strconv.FormatUint(seq, 10), mac)
	})
	if err != nil {
		return 0, false, err
	}
	if s == (state{}) {
		return 0, false, nil
	}
	return s.AckedSeq, true, nil
}

// Forwarder ships the records of one log.
type Forwarder struct {
	log *audit.Log
	cfg Config
	tls *tls.Config
	st  state

	mu     sync.Mutex
	status Status
	conn   net.Conn
	// unwatch ends the watch that closes the connection when the context ends
	unwatch func() bool
}

// New checks the configuration, loads the certificates and the saved position. It does not connect.
func New(l *audit.Log, cfg Config) (*Forwarder, error) {
	if l == nil {
		return nil, errors.New("auditfwd: no audit log")
	}
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("auditfwd: the collector's address must be host:port, not %q", cfg.Addr)
	}
	if cfg.StateFile == "" {
		return nil, errors.New("auditfwd: a state file is required")
	}
	if cfg.Batch == 0 {
		cfg.Batch = DefaultBatch
	}
	if cfg.Batch < 1 || cfg.Batch > audit.MaxBatch {
		return nil, fmt.Errorf("auditfwd: a batch is 1 to %d records", audit.MaxBatch)
	}
	if cfg.Wait <= 0 {
		cfg.Wait = DefaultWait
	}
	if cfg.Settle <= 0 {
		cfg.Settle = DefaultSettle
	}
	if cfg.AckWait <= 0 {
		cfg.AckWait = DefaultAckWait
	}
	if cfg.Backoff <= 0 {
		cfg.Backoff = DefaultBackoff
	}
	if cfg.MaxBackoff < cfg.Backoff {
		cfg.MaxBackoff = DefaultMaxBackoff
		if cfg.MaxBackoff < cfg.Backoff {
			cfg.MaxBackoff = cfg.Backoff
		}
	}
	if cfg.Hostname == "" {
		cfg.Hostname, _ = os.Hostname()
	}
	t := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
	if t.ServerName == "" {
		t.ServerName = host
	}
	if cfg.CAFile != "" {
		pemBytes, err := readSmall(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("auditfwd: the CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("auditfwd: %s holds no certificate", filepath.Base(cfg.CAFile))
		}
		t.RootCAs = pool
	}
	if cfg.CertFile != "" || cfg.KeyFile != "" {
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, errors.New("auditfwd: a client certificate needs both the certificate and the key")
		}
		certPEM, err := readSmall(cfg.CertFile)
		if err != nil {
			return nil, fmt.Errorf("auditfwd: the client certificate: %w", err)
		}
		keyPEM, err := readPrivate(cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("auditfwd: the client key: %w", err)
		}
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("auditfwd: the client certificate and key do not make a pair: %w", err)
		}
		t.Certificates = []tls.Certificate{c}
	}
	f := &Forwarder{log: l, cfg: cfg, tls: t}
	if f.st, err = loadState(cfg.StateFile, l); err != nil {
		return nil, err
	}
	f.status.Acked = f.st.AckedSeq
	return f, nil
}

// readSmall reads a certificate or key file of a sane size.
func readSmall(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the operator's path
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s must not be writable by group or others (it decides whom the collector is taken for)", filepath.Base(path))
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(b) > 1<<20 {
		return nil, fmt.Errorf("%s cannot be read or is too large", filepath.Base(path))
	}
	return b, nil
}

// readPrivate reads a key file, checking the file that is read and not the name: a regular file owned by the service, mode 0600.
func readPrivate(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the operator's path
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ok || int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s must be a regular file, owned by the service, mode 0600", filepath.Base(path))
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(b) > 1<<20 {
		return nil, fmt.Errorf("%s cannot be read or is too large", filepath.Base(path))
	}
	return b, nil
}

func loadState(path string, l *audit.Log) (state, error) {
	return readState(path, func(seq uint64, mac string) string { return seal(l, seq, mac) })
}

func readState(path string, sealer func(uint64, string) string) (state, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the operator's path
	if errors.Is(err, os.ErrNotExist) {
		return state{}, nil
	}
	if err != nil {
		return state{}, fmt.Errorf("auditfwd: the state file: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return state{}, fmt.Errorf("auditfwd: the state file: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ok || int(st.Uid) != os.Geteuid() {
		return state{}, fmt.Errorf("auditfwd: %s must be a regular file, owned by the service, mode 0600", filepath.Base(path))
	}
	b, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil || len(b) > maxState {
		return state{}, errors.New("auditfwd: the state file cannot be read or is too large")
	}
	var s state
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return state{}, fmt.Errorf("auditfwd: the state file is not valid: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return state{}, errors.New("auditfwd: the state file has data after its document")
	}
	if (s.AckedSeq == 0) != (s.AckedMAC == "") {
		return state{}, errors.New("auditfwd: the position in the state file is not a position: a record number goes with the MAC of that record")
	}
	if !hmac.Equal([]byte(sealer(s.AckedSeq, s.AckedMAC)), []byte(s.Chk)) {
		return state{}, fmt.Errorf("auditfwd: the position in %s was changed (its seal does not match the audit key)", filepath.Base(path))
	}
	return s, nil
}

func (f *Forwarder) saveState() error {
	f.st.Chk = seal(f.log, f.st.AckedSeq, f.st.AckedMAC)
	b, err := json.Marshal(f.st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(f.cfg.StateFile)
	tmp, err := os.CreateTemp(dir, ".fwd-*")
	if err != nil {
		return fmt.Errorf("auditfwd: %w", err)
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auditfwd: %w", err)
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auditfwd: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auditfwd: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("auditfwd: %w", err)
	}
	if err := os.Rename(name, f.cfg.StateFile); err != nil {
		return fmt.Errorf("auditfwd: %w", err)
	}
	ok = true
	if d, err := os.Open(dir); err == nil { //nolint:gosec // the state directory
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Status returns what the forwarder knows about itself.
func (f *Forwarder) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *Forwarder) set(update func(*Status)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	update(&f.status)
}

// Run forwards until ctx ends. The channel is closed when it has stopped.
func (f *Forwarder) Run(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer f.disconnect()
		delay := f.cfg.Backoff
		for ctx.Err() == nil {
			again, err := f.round(ctx)
			switch {
			case err != nil:
				f.disconnect()
				f.set(func(s *Status) { s.LastError, s.Connected = err.Error(), false })
				if !sleep(ctx, delay) {
					return
				}
				if delay *= 2; delay > f.cfg.MaxBackoff {
					delay = f.cfg.MaxBackoff
				}
				continue
			case again:
				continue // more records are waiting
			}
			delay = f.cfg.Backoff
			f.set(func(s *Status) { s.LastError = "" })
			select {
			case <-ctx.Done():
			case <-f.log.Changed():
			case <-time.After(f.cfg.Wait):
			}
		}
	}()
	return done
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (f *Forwarder) disconnect() {
	if f.unwatch != nil {
		f.unwatch()
		f.unwatch = nil
	}
	if f.conn != nil {
		_ = f.conn.Close()
		f.conn = nil
	}
	f.set(func(s *Status) { s.Connected = false })
}

// round sends one batch. It returns true when it did, so that the caller goes on at once.
func (f *Forwarder) round(ctx context.Context) (bool, error) {
	recs, err := f.log.RecordsAfter(f.st.AckedSeq, f.st.AckedMAC, f.cfg.Batch)
	var pruned *audit.PrunedError
	switch {
	case errors.As(err, &pruned):
		return true, f.skipPruned(pruned)
	case err != nil:
		if strings.Contains(err.Error(), "past the end") {
			return false, fmt.Errorf("the position that was sent (record %d) is ahead of the log: the log was rolled back or replaced; "+
				"check it with audit verify in the console of the SBC; audit forward-again sends it from the start (%s holds the position)", f.st.AckedSeq, filepath.Base(f.cfg.StateFile))
		}
		return false, fmt.Errorf("the audit log cannot be read for forwarding (not sent past record %d): %w", f.st.AckedSeq, err)
	case len(recs) == 0:
		head, _ := f.log.Head()
		f.set(func(s *Status) { s.Head = head })
		return false, nil
	}
	if err := f.ensure(ctx); err != nil {
		return false, err
	}
	var buf bytes.Buffer
	for _, r := range recs {
		m := format(r, f.cfg.Hostname)
		fmt.Fprintf(&buf, "%d ", len(m))
		buf.Write(m)
	}
	if err := f.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return false, err
	}
	if _, err := f.conn.Write(buf.Bytes()); err != nil {
		return false, fmt.Errorf("sending: %w", err)
	}
	if err := f.alive(); err != nil {
		return false, err
	}
	last := recs[len(recs)-1]
	prevState := f.st
	f.st = state{AckedSeq: last.Seq, AckedMAC: last.MAC}
	if err := f.saveState(); err != nil {
		f.st = prevState
		return false, err
	}
	head, _ := f.log.Head()
	f.set(func(s *Status) { s.Acked, s.Head, s.Connected, s.LastError = last.Seq, head, true, "" })
	return true, nil
}

// alive checks that the collector has not closed the connection (a collector never writes to us, so any read result but a timeout means it
// has) and, where the system can tell, that its TCP has taken what was written: a write that returned only means the kernel has the
// bytes. A batch for which either fails is not counted as sent, and the next connection sends it again.
func (f *Forwarder) alive() error {
	deadline := time.Now().Add(f.cfg.AckWait)
	wait := f.cfg.Settle
	for {
		if err := f.conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
			return err
		}
		var one [1]byte
		n, err := f.conn.Read(one[:])
		var ne net.Error
		switch {
		case errors.As(err, &ne) && ne.Timeout():
		case err == nil && n > 0:
			return errors.New("the collector sent data, which a syslog collector does not do")
		default:
			return fmt.Errorf("the collector closed the connection: %w", err)
		}
		queued, known := unsent(f.conn)
		if !known || queued == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the collector's TCP has not acknowledged %d bytes in %s: the records are not counted as sent", queued, f.cfg.AckWait)
		}
		wait = 20 * time.Millisecond
	}
}

func (f *Forwarder) ensure(ctx context.Context) error {
	if f.conn != nil {
		return nil
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: f.tls}
	c, err := d.DialContext(ctx, "tcp", f.cfg.Addr)
	if err != nil {
		return fmt.Errorf("connecting to the collector: %w", err)
	}
	f.conn = c
	// stopping interrupts a write that is blocked: closing the connection fails it at once
	f.unwatch = context.AfterFunc(ctx, func() { _ = c.Close() })
	f.set(func(s *Status) { s.Connected = true })
	return nil
}

// Flush sends what is waiting, for a service that is stopping and has just written its last records. It returns when the forwarder is up
// to date, or with the error that stopped it (or ctx's). Call it after Run has stopped.
func (f *Forwarder) Flush(ctx context.Context) error {
	defer f.disconnect()
	for ctx.Err() == nil {
		again, err := f.round(ctx)
		if err != nil {
			return err
		}
		if !again {
			return nil
		}
	}
	return ctx.Err()
}

// skipPruned moves the position to the oldest record the log still has, and records that the ones before it were never forwarded. The
// record is written first: if it cannot be, the position stays, the next round tries again, and nothing is skipped without a trace.
func (f *Forwarder) skipPruned(p *audit.PrunedError) error {
	lostFrom := f.st.AckedSeq + 1
	if _, err := f.log.Append(audit.Event{Actor: "system", Action: "audit.forward.gap", Result: audit.ResultError,
		Detail: map[string]string{"lost_from": strconv.FormatUint(lostFrom, 10), "lost_to": strconv.FormatUint(p.First-1, 10)}}); err != nil {
		return fmt.Errorf("recording the gap of pruned records: %w", err)
	}
	prev := f.st
	f.st = state{AckedSeq: p.First - 1, AckedMAC: p.PrevMAC}
	if err := f.saveState(); err != nil {
		f.st = prev
		return err
	}
	return nil
}

// ---- the message ---------------------------------------------------------------------------------

// format makes the RFC 5424 message of a record (without the octet count). The sequence number, the previous MAC and the MAC come first,
// so that a collector that cuts long messages keeps what it needs to check the chain; the details are one JSON object in one parameter,
// so that no name is cut, changed or lost. A field that is empty is left out: empty and absent are the same in the log, too.
func format(r audit.Record, host string) []byte {
	sev := 6 // informational
	switch r.Result {
	case audit.ResultDenied:
		sev = 4 // warning
	case audit.ResultError:
		sev = 3 // error
	}
	const facility = 13 // log audit
	var b bytes.Buffer
	// TIME-SECFRAC is 1 to 6 digits in RFC 5424: microseconds
	fmt.Fprintf(&b, "<%d>1 %s %s %s - %s [%s", facility*8+sev, r.Time.UTC().Format("2006-01-02T15:04:05.999999Z07:00"), token(host, 255), appName, token(r.Action, 32), sdID)
	param := func(name, value string) {
		if value != "" {
			fmt.Fprintf(&b, ` %s="%s"`, name, escape(value))
		}
	}
	param("seq", strconv.FormatUint(r.Seq, 10))
	param("prev", r.Prev)
	param("mac", r.MAC)
	param("actor", r.Actor)
	param("role", r.Role)
	param("source", r.Source)
	param("target", r.Target)
	param("result", r.Result)
	if len(r.Detail) > 0 {
		if j, err := json.Marshal(r.Detail); err == nil { // map keys are sorted
			param("detail", string(j))
		}
	}
	fmt.Fprintf(&b, "] %s %s %s %s", r.Actor, r.Action, r.Target, r.Result)
	return b.Bytes()
}

// token makes a header field: printable ASCII without spaces, cut to max, "-" when nothing is left.
func token(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= max {
			break
		}
		if r < 33 || r > 126 {
			r = '_'
		}
		b.WriteRune(r)
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// escape is the escaping of a parameter value (RFC 5424, 6.3.3).
func escape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(s)
}
