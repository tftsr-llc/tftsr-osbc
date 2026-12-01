// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// SyslogConfig says where alarms go: a syslog collector over TLS (RFC 5425), the same way the audit log is forwarded. There is no
// plaintext channel and no way to switch the certificate check off. The collector's certificate must be valid for ServerName (the host of
// Addr when empty) and signed by one of the CAs in CAFile (the system's when empty).
type SyslogConfig struct {
	Addr       string
	ServerName string
	CAFile     string
	CertFile   string
	KeyFile    string
	Hostname   string
}

// Sink takes events one at a time; an error means the event was not taken and is tried again.
type Sink interface {
	Send(ctx context.Context, ev Event) error
}

// Syslog is the channel to a collector.
type Syslog struct {
	cfg  SyslogConfig
	tls  *tls.Config
	conn net.Conn
}

const (
	appName     = "osbc-alarm"
	sdID        = "osbc@32473" // an enterprise number reserved for documentation (RFC 5612)
	facility    = 16           // local0
	dialTimeout = 10 * time.Second
	sendTimeout = 15 * time.Second
	maxCertFile = 1 << 20
)

// NewSyslog checks the configuration and reads the certificates.
func NewSyslog(cfg SyslogConfig) (*Syslog, error) {
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("alarm: the collector's address must be host:port, not %q", cfg.Addr)
	}
	if cfg.Hostname == "" {
		cfg.Hostname, _ = os.Hostname()
	}
	t := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
	if t.ServerName == "" {
		t.ServerName = host
	}
	if cfg.CAFile != "" {
		b, err := readFile(cfg.CAFile, false)
		if err != nil {
			return nil, fmt.Errorf("alarm: the CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("alarm: the CA file holds no certificate")
		}
		t.RootCAs = pool
	}
	if cfg.CertFile != "" || cfg.KeyFile != "" {
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, errors.New("alarm: a client certificate needs both the certificate and the key")
		}
		certPEM, err := readFile(cfg.CertFile, false)
		if err != nil {
			return nil, fmt.Errorf("alarm: the client certificate: %w", err)
		}
		keyPEM, err := readFile(cfg.KeyFile, true)
		if err != nil {
			return nil, fmt.Errorf("alarm: the client key: %w", err)
		}
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("alarm: the client certificate and key do not make a pair: %w", err)
		}
		t.Certificates = []tls.Certificate{c}
	}
	return &Syslog{cfg: cfg, tls: t}, nil
}

// readFile reads a certificate or key: a regular file of a sane size, and a key only when its owner alone can read it.
func readFile(path string, private bool) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxCertFile {
		return nil, errors.New("not a regular file of a sane size")
	}
	if private && fi.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("a private key must not be readable by others")
	}
	return os.ReadFile(path) //nolint:gosec // an operator-configured path, checked above
}

// FormatSyslog is the RFC 5424 message of an event. A cleared alarm and an acknowledgement are informational; otherwise the alarm's
// severity gives the syslog severity.
func FormatSyslog(ev Event, host string) []byte {
	sev := map[Severity]int{Critical: 2, Major: 3, Minor: 4, Warning: 5, Info: 6}[ev.Alarm.Severity]
	state := "raised"
	switch ev.Kind {
	case "cleared":
		state, sev = "cleared", 6
	case "acked":
		state, sev = "acknowledged", 6
	}
	a := ev.Alarm
	var b bytes.Buffer
	fmt.Fprintf(&b, "<%d>1 %s %s %s - %s [%s", facility*8+sev, ev.Time.UTC().Format("2006-01-02T15:04:05.999999Z07:00"), token(host, 255), appName, token(a.ID, 32), sdID)
	fmt.Fprintf(&b, ` seq="%d" id="%s" key="%s" severity="%s" state="%s"`, a.Seq, escape(a.ID), escape(a.Key), escape(string(a.Severity)), state)
	if a.Detail != "" {
		fmt.Fprintf(&b, ` detail="%s"`, escape(a.Detail))
	}
	if a.AckedBy != "" {
		fmt.Fprintf(&b, ` acked_by="%s"`, escape(a.AckedBy))
	}
	fmt.Fprintf(&b, "] %s %s %s: %s", a.ID, a.Severity, state, a.Title)
	if a.Detail != "" {
		b.WriteString(": " + a.Detail)
	}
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

// alive says whether the connection is still open: a server that has closed it shows as a read that ends at once, not as a timeout.
func alive(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(time.Millisecond))
	var one [1]byte
	_, err := c.Read(one[:])
	_ = c.SetReadDeadline(time.Time{})
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Send writes the event as one octet-counted frame (RFC 5425) and returns when it is written. A connection the collector has closed is
// replaced first, so an event is not written into a dead one.
func (s *Syslog) Send(ctx context.Context, ev Event) error {
	if s.conn != nil && !alive(s.conn) {
		_ = s.conn.Close()
		s.conn = nil
	}
	if s.conn == nil {
		d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: s.tls}
		c, err := d.DialContext(ctx, "tcp", s.cfg.Addr)
		if err != nil {
			return fmt.Errorf("connecting to the collector: %w", err)
		}
		s.conn = c
	}
	msg := FormatSyslog(ev, s.cfg.Hostname)
	frame := append([]byte(strconv.Itoa(len(msg))+" "), msg...)
	_ = s.conn.SetWriteDeadline(time.Now().Add(sendTimeout))
	if _, err := io.Copy(s.conn, bytes.NewReader(frame)); err != nil {
		_ = s.conn.Close()
		s.conn = nil
		return fmt.Errorf("writing to the collector: %w", err)
	}
	return nil
}

// Close drops the connection.
func (s *Syslog) Close() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}

// doneEvery is how many events are taken between two writes of the state: a crash repeats at most this many (delivery is at least once).
const doneEvery = 50

// Deliver hands the pending events to the sink, oldest first, and stops at the first the sink does not take (it stays queued). It returns how
// many were taken. A sink that fails raises the alarm "alarm.delivery.failing" for its name (the alarm is queued like any other and reaches
// the sink when it works again); one that works clears it. A sink that fails because ctx ended is not a failing sink.
func Deliver(ctx context.Context, e *Engine, s Sink, name string) int {
	n := 0
	for pass := 0; pass < 2; pass++ {
		var last uint64
		taken := 0
		for _, ev := range e.Pending() {
			if ctx.Err() != nil { // stopping: nothing more is written to the collector
				e.Done(last)
				return n
			}
			sctx, cancel := context.WithTimeout(ctx, sendTimeout+dialTimeout)
			err := s.Send(sctx, ev)
			cancel()
			if err != nil {
				e.Done(last)
				if ctx.Err() == nil {
					if rerr := e.Raise("alarm.delivery.failing", name, err.Error()); rerr != nil {
						e.report("alarm: the channel %s fails (%v) and the alarm for it could not be raised: %v", name, err, rerr)
					}
				}
				return n
			}
			last = ev.Seq
			n++
			taken++
			if taken%doneEvery == 0 {
				e.Done(last)
			}
		}
		e.Done(last)
		// the channel works: its failure alarm ends, and the clearing is delivered in the second pass
		if !hasActive(e, "alarm.delivery.failing", name) {
			break
		}
		if err := e.Clear("alarm.delivery.failing", name); err != nil {
			e.report("alarm: the alarm for the channel %s could not be cleared: %v", name, err)
			break
		}
	}
	return n
}

func hasActive(e *Engine, id, key string) bool {
	for _, a := range e.Active() {
		if a.ID == id && a.Key == key {
			return true
		}
	}
	return false
}

// Run delivers every few seconds, and repeats the critical alarms that are a day old, until ctx ends.
func Run(ctx context.Context, e *Engine, s Sink, name string, every time.Duration) {
	if every <= 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		_ = e.Tick()
		Deliver(ctx, e, s, name)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
