// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"bufio"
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
	"sync"
	"sync/atomic"
	"time"
)

// Limits of a SIP message read from a recording server over a stream: the server is not trusted to send a sane one.
const (
	maxStreamLine = 4096
	maxStreamHead = 16 << 10
	maxStreamBody = 64 << 10
)

// StreamDialer opens recording sessions over TCP or TLS (RFC 3261 section 18 and RFC 5923: one connection for each recording session, kept for its life, so the
// server's own requests of the session, and the BYE of ours, go over it). Over TLS the server is verified against the configured authorities and the name it
// is configured by; nothing of the call (its metadata, its media address) is sent before that.
type StreamDialer struct {
	Media Media
	// Transport is "tcp" or "tls".
	Transport string
	// TLS is the configuration of a "tls" transport: the authorities that vouch for the servers (RootCAs, never the system's), and the certificate the SBC presents
	// when the server asks for one. The server name is set from the address of the server.
	TLS *tls.Config
	// Local is the address the dialer connects from (a service address of the SBC, port 0); FromURI is the SBC's own URI in the INVITE.
	Local   string
	FromURI string
	// URI gives the request URI for a server address.
	URI func(server string) string
	// Timeout bounds the connection and the wait for the final answer (default 8 s).
	Timeout time.Duration
	// Logf writes to the journal. Nil writes nothing.
	Logf func(format string, args ...any)
}

// readMessage reads one SIP message framed by its Content-Length (RFC 3261 section 18.3), with the size of the head and of the body bounded. A missing
// Content-Length is an empty body.
func readMessage(br *bufio.Reader) ([]byte, error) {
	var head []byte
	clen := 0
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return nil, errors.New("siprec: a line of the server's message is too long")
			}
			return nil, err
		}
		if len(head)+len(line) > maxStreamHead {
			return nil, errors.New("siprec: the head of the server's message is too large")
		}
		head = append(head, line...)
		s := strings.TrimRight(string(line), "\r\n")
		if s == "" {
			if len(head) == len(line) {
				head = head[:0] // a blank line before the message (RFC 3261 7.5): skipped
				continue
			}
			break
		}
		if k, v, ok := strings.Cut(s, ":"); ok {
			if n := strings.ToLower(strings.TrimSpace(k)); n == "content-length" || n == "l" {
				c, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || c < 0 || c > maxStreamBody {
					return nil, errors.New("siprec: the server's message has a body that is not acceptable")
				}
				clen = c
			}
		}
	}
	if clen > 0 {
		body := make([]byte, clen)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, err
		}
		head = append(head, body...)
	}
	return head, nil
}

type streamConn struct {
	conn net.Conn
	br   *bufio.Reader
	mu   sync.Mutex // writes
}

// streamWriteTimeout bounds one write to the server. The deadline is taken off again afterwards: a deadline left in the past would fail the writes that the TLS
// layer makes by itself inside a read (the answer to a key update), and once a write fails a TLS connection fails all later ones.
var streamWriteTimeout = 5 * time.Second

// write sends a message; a write that fails (or times out) ends the connection: nothing more can be sent on it, and the reader then sees the recording lost.
func (s *streamConn) write(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
	_, err := s.conn.Write(b)
	_ = s.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		_ = s.conn.Close()
	}
	return err
}

func hostOf(server string) string {
	h, _, err := net.SplitHostPort(server)
	if err != nil {
		return server
	}
	return h
}

// connect opens the connection (and, for TLS, verifies the server) before anything of the call is sent.
func (d *StreamDialer) connect(ctx context.Context, server string) (*streamConn, *net.TCPAddr, error) {
	var local net.Addr
	if d.Local != "" {
		la, err := net.ResolveTCPAddr("tcp", d.Local)
		if err != nil {
			return nil, nil, err
		}
		local = la
	}
	nd := net.Dialer{LocalAddr: local}
	c, err := nd.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, nil, err
	}
	if d.Transport == "tls" {
		cfg := d.TLS.Clone()
		cfg.ServerName = hostOf(server) // always the server's own: one name configured for all would vouch for all
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}
		cfg.InsecureSkipVerify = false
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, nil, fmt.Errorf("siprec: the TLS connection to the recording server failed: %w", err)
		}
		c = tc
	}
	ra, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		_ = c.Close()
		return nil, nil, errors.New("siprec: the connection has no address")
	}
	return &streamConn{conn: c, br: bufio.NewReaderSize(c, maxStreamLine)}, ra, nil
}

// await reads until the final answer to the request of that method and Call-ID; what else arrives meanwhile (provisional answers, a request of the server) is
// passed over.
func (s *streamConn) await(ctx context.Context, callID, method string) (reply, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = s.conn.SetReadDeadline(dl)
	}
	for {
		raw, err := readMessage(s.br)
		if err != nil {
			if ctx.Err() != nil || isTimeout(err) {
				return reply{}, errors.New("siprec: the recording server did not answer in time")
			}
			return reply{}, err
		}
		r, err := parseReply(raw)
		if err != nil || r.h.Get("Call-ID") != callID || !strings.HasSuffix(r.h.Get("CSeq"), " "+method) {
			continue
		}
		if r.status >= 200 {
			return r, nil
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Start subscribes to the call's media, connects to the server, sends the INVITE and returns the recording once the server has answered 2xx.
func (d *StreamDialer) Start(ctx context.Context, server string, s Session) (Recording, error) {
	switch {
	case d.Transport == "tls" && (d.TLS == nil || d.TLS.RootCAs == nil):
		return nil, errors.New("siprec: tls needs the authorities that vouch for the recording servers")
	case d.Transport != "tls" && d.Transport != "tcp":
		return nil, errors.New("siprec: the transport of a stream dialer is tcp or tls")
	}
	to := d.Timeout
	if to <= 0 {
		to = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	sub, err := d.Media.Subscribe(ctx, s.CallID, []string{s.FromTag, s.ToTag})
	if err != nil {
		return nil, err
	}
	fail := func(e error) (Recording, error) {
		uctx, ucancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer ucancel()
		_ = d.Media.Unsubscribe(uctx, s.CallID, sub.Tag)
		return nil, e
	}
	sc, ra, err := d.connect(ctx, server)
	if err != nil {
		return fail(err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = sc.conn.Close()
		}
	}()
	local := sc.conn.LocalAddr().String()
	proto := strings.ToUpper(d.Transport)
	offer, streams := labelled(sub.SDP)
	s = withStreams(s, streams)
	meta, err := BuildMetadata(s)
	if err != nil {
		return fail(err)
	}
	inv := Invite{RequestURI: d.URI(server), From: d.FromURI, FromTag: token(6), To: d.URI(server), CallID: token(12) + "@siprec", CSeq: 1,
		Branch: "z9hG4bK" + token(6), Via: local, Transport: proto, Contact: "sip:siprec@" + local + ";transport=" + d.Transport, SDP: offer, Metadata: meta}
	msg, err := BuildInvite(inv)
	if err != nil {
		return fail(err)
	}
	if err := sc.write(msg); err != nil {
		return fail(err)
	}
	final, err := sc.await(ctx, inv.CallID, "INVITE")
	if err != nil {
		return fail(err)
	}
	dlg := Dialog{RequestURI: inv.RequestURI, From: inv.From, FromTag: inv.FromTag, To: inv.To, ToTag: toTagOf(final), CallID: inv.CallID, Via: local, Transport: proto, Branch: inv.Branch}
	if final.status < 200 || final.status > 299 {
		if ack, aerr := dlg.Ack(1); aerr == nil {
			_ = sc.write(ack)
		}
		return fail(fmt.Errorf("siprec: the recording server answered %d", final.status))
	}
	if dlg.ToTag == "" {
		return fail(errors.New("siprec: the 200 has no To tag"))
	}
	contact := strings.TrimSuffix(strings.TrimPrefix(strings.SplitN(final.h.Get("Contact"), ";", 2)[0], "<"), ">")
	if contact == "" || !safe(contact) {
		contact = inv.RequestURI
	}
	dlg.RequestURI, dlg.Branch = contact, "z9hG4bK"+token(6)
	endSession := func() {
		if bye, err := dlg.Bye(2); err == nil {
			_ = sc.write(bye)
		}
	}
	if err := checkAnswer(offer, final.body, ra.IP); err != nil {
		endSession()
		return fail(err)
	}
	if err := d.Media.Answer(ctx, s.CallID, sub.Tag, final.body); err != nil {
		endSession()
		return fail(err)
	}
	ackDlg := dlg
	ackDlg.Branch = "z9hG4bK" + token(6)
	ack, err := ackDlg.Ack(1)
	if err != nil {
		endSession()
		return fail(err)
	}
	if err := sc.write(ack); err != nil {
		endSession()
		return fail(err)
	}
	ok = true
	_ = sc.conn.SetReadDeadline(time.Time{})
	own := *d
	own.Local = ""
	r := &streamRecording{server: server, own: own, sc: sc, dlg: dlg, media: d.Media, logf: d.Logf, callID: s.CallID, tag: sub.Tag, lost: make(chan struct{}), watching: make(chan struct{}), byeDone: make(chan struct{})}
	go r.watch() //nolint:gosec,contextcheck // the reader outlives the context of Start: it ends with the recording
	return r, nil
}

type streamRecording struct {
	server   string
	own      StreamDialer // connects from the host's own address
	sc       *streamConn
	dlg      Dialog
	media    Media
	callID   string
	tag      string
	logf     func(format string, args ...any)
	refused  sync.Once // the first request that was refused is in the journal
	once     sync.Once
	err      error
	lost     chan struct{}
	lostOnce sync.Once
	stopping atomic.Bool
	watching chan struct{} // closed when the reader has ended
	byeDone  chan struct{} // closed when the server answered our BYE
	byeOnce  sync.Once
}

func (r *streamRecording) Server() string { return r.server }

// Lost is closed when the server ended the session (its BYE) or the connection dropped: nothing more can be sent on it, and the copy of the media is stopped.
func (r *streamRecording) Lost() <-chan struct{} { return r.lost }

func (r *streamRecording) markLost() {
	_ = r.sc.conn.Close() // nothing more can be sent on it, and nobody calls End on a recording that was lost: the descriptor would stay
	r.lostOnce.Do(func() { close(r.lost) })
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	_ = r.media.Unsubscribe(ctx, r.callID, r.tag)
	cancel()
}

// watch answers what the server sends in the session (its BYE ends the recording, an OPTIONS is answered, anything else refused) and notes the answer to our
// BYE. Only a message of the session's own Call-ID is taken.
func (r *streamRecording) watch() {
	defer close(r.watching)
	for {
		raw, err := readMessage(r.sc.br)
		if err != nil {
			if !r.stopping.Load() {
				r.markLost()
			}
			return
		}
		if strings.HasPrefix(string(raw), "SIP/2.0 ") {
			if rp, err := parseReply(raw); err == nil && rp.h.Get("Call-ID") == r.dlg.CallID && strings.HasSuffix(rp.h.Get("CSeq"), " BYE") && rp.status >= 200 {
				r.byeOnce.Do(func() { close(r.byeDone) })
			}
			continue
		}
		method, h, ok := parseRequest(raw)
		if !ok || h.Get("Call-ID") != r.dlg.CallID {
			continue
		}
		code := "200 OK"
		switch method {
		case "BYE", "OPTIONS":
		default:
			code = "488 Not Acceptable Here"
			r.refused.Do(func() { sayRefused(r.logf, method, r.server, r.callID) })
		}
		resp := "SIP/2.0 " + code + "\r\n"
		for _, name := range []string{"Via", "From", "To", "Call-ID", "CSeq"} {
			for _, v := range h.Values(name) {
				if safe(v) {
					resp += name + ": " + v + "\r\n"
				}
			}
		}
		_ = r.sc.write([]byte(resp + "Content-Length: 0\r\n\r\n"))
		if method == "BYE" {
			r.markLost()
			return
		}
	}
}

// End sends the BYE, waits for its answer (a few seconds at most), stops the copy of the media and closes the connection. It is safe to call twice. When the
// server ended the session itself, or the connection is gone, there is nothing to send.
func (r *streamRecording) End() error {
	r.once.Do(func() {
		defer func() {
			r.stopping.Store(true)
			_ = r.sc.conn.Close()
			<-r.watching
		}()
		select {
		case <-r.lost:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = r.media.Unsubscribe(ctx, r.callID, r.tag)
		if hasLeft(r.media) {
			r.err = r.byeFromOwn(ctx)
			return
		}
		bye, err := r.dlg.Bye(2)
		if err != nil {
			r.err = err
			return
		}
		if err := r.sc.write(bye); err != nil {
			r.err = err
			return
		}
		select {
		case <-r.byeDone:
		case <-r.lost:
		case <-ctx.Done():
			r.err = errors.New("siprec: the recording server did not answer the BYE in time")
		}
	})
	return r.err
}

// byeFromOwn ends the session over a new connection: the address of the old one is the other node's now.
func (r *streamRecording) byeFromOwn(ctx context.Context) error {
	sc, _, err := r.own.connect(ctx, r.server)
	if err != nil {
		return err
	}
	defer func() { _ = sc.conn.Close() }()
	dlg := r.dlg
	dlg.Via = sc.conn.LocalAddr().String()
	bye, err := dlg.Bye(2)
	if err != nil {
		return err
	}
	if err := sc.write(bye); err != nil {
		return err
	}
	_, err = sc.await(ctx, dlg.CallID, "BYE")
	return err
}

// maxTLSFile bounds a file of the TLS context read at start.
const maxTLSFile = 1 << 20

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a file of the service's own folder, named by the configuration the service validated
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxTLSFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxTLSFile {
		return nil, fmt.Errorf("siprec: %s is too large", path)
	}
	return b, nil
}

// TLSConfig reads the files of the service's TLS context: the authorities that vouch for the recording servers (the system's are never used) and, when the
// files are named, the certificate and key the SBC presents.
func TLSConfig(caFile, certFile, keyFile string) (*tls.Config, error) {
	ca, err := readBounded(caFile)
	if err != nil {
		return nil, fmt.Errorf("siprec: the authorities of the recording servers: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("siprec: the file of the authorities of the recording servers holds no certificate")
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if certFile != "" || keyFile != "" {
		crt, err := readBounded(certFile)
		if err != nil {
			return nil, fmt.Errorf("siprec: the certificate: %w", err)
		}
		key, err := readBounded(keyFile)
		if err != nil {
			return nil, fmt.Errorf("siprec: the key: %w", err)
		}
		pair, err := tls.X509KeyPair(crt, key)
		if err != nil {
			return nil, fmt.Errorf("siprec: the certificate and key: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

// NewDialer makes the dialer of the service's configuration: datagrams for udp, a connection for each recording for tcp and tls.
func NewDialer(cfg ServiceConfig, media Media, logf func(format string, args ...any)) (Dialer, error) {
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if timeout == 0 {
		timeout = 8 * time.Second
	}
	uri := func(server string) string { return "sip:" + server }
	switch cfg.Transport {
	case "", "udp":
		return &UDPDialer{Media: media, Local: cfg.Local, FromURI: cfg.FromURI, Timeout: timeout, Logf: logf, URI: uri}, nil
	case "tcp":
		return &StreamDialer{Media: media, Transport: "tcp", Local: cfg.Local, FromURI: cfg.FromURI, Timeout: timeout, Logf: logf, URI: func(server string) string { return "sip:" + server + ";transport=tcp" }}, nil
	case "tls":
		tc, err := TLSConfig(cfg.CAFile, cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		return &StreamDialer{Media: media, Transport: "tls", TLS: tc, Local: cfg.Local, FromURI: cfg.FromURI, Timeout: timeout, Logf: logf, URI: func(server string) string { return "sip:" + server + ";transport=tls" }}, nil
	}
	return nil, errors.New("siprec: the transport is udp, tcp or tls")
}
