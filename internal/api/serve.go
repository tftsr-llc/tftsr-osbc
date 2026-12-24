// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
)

// Timeouts and limits of the management listener: a slow or hostile client cannot hold a connection or send an endless header.
const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 60 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 64 << 10
	shutdownGrace     = 10 * time.Second
	// MaxConns is how many connections the management plane keeps open at once.
	MaxConns = 256
	// MaxConnsPerSource is how many of them one address (an IPv6 address by its /64) may hold, so that one host cannot take every slot.
	MaxConnsPerSource = 16
)

// LoadCertificate loads the server's certificate and private key. The key file must be a regular file (not a link), owned by the user
// running the service, closed to its group and others (mode 0600).
func LoadCertificate(certFile, keyFile string) (tls.Certificate, error) {
	f, err := os.OpenFile(keyFile, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the operator's path
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("api: private key %s: %w (a link is refused)", keyFile, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("api: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return tls.Certificate{}, fmt.Errorf("api: private key %s is not a regular file", keyFile)
	case fi.Mode().Perm()&0o077 != 0:
		return tls.Certificate{}, fmt.Errorf("api: private key %s (mode %04o) can be used by its group or others (the signalling service's group reads /etc/osbc); use 0600", keyFile, fi.Mode().Perm())
	case !ok || int(st.Uid) != os.Geteuid():
		return tls.Certificate{}, fmt.Errorf("api: private key %s is not owned by the user running the service", keyFile)
	}
	pem, err := readAll(f)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("api: %w", err)
	}
	cert, err := os.ReadFile(certFile) //nolint:gosec // the operator's path
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("api: certificate: %w", err)
	}
	c, err := tls.X509KeyPair(cert, pem)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("api: the certificate and key do not make a pair: %w", err)
	}
	return c, nil
}

func readAll(f *os.File) ([]byte, error) {
	b := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for len(b) < 1<<20 {
		n, err := f.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return nil, err
			}
			return b, nil
		}
	}
	return nil, errors.New("the key file is larger than any key")
}

// NewHTTPServer wraps the handler in an HTTPS server with timeouts, a header limit and TLS 1.2 as the least version.
func NewHTTPServer(h http.Handler, cert tls.Certificate, logger *log.Logger) *http.Server {
	if logger == nil {
		logger = log.New(os.Stderr, "osbc-api: ", log.LstdFlags)
	}
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          logger,
		// HTTP/1.1 only: one request at a time per connection, with no multiplexed streams to multiply what one client can ask for
		DisableGeneralOptionsHandler: true, // OPTIONS * would otherwise be answered outside the pipeline, without its headers
		TLSConfig:                    &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}},
		TLSNextProto:                 map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
}

// Serve serves HTTPS on ln until ctx ends, then stops gracefully (open requests get shutdownGrace to finish).
func Serve(ctx context.Context, ln net.Listener, srv *http.Server) error {
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-errc:
		_ = srv.Close() // an error the server cannot recover from still ends its connections
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
		return err
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ConnLimit is the connections the management plane may hold: every listener of the service (its own address, the management address of a pair) takes from the same
// one, so that a second listener does not double what one host, or all of them, can hold.
type ConnLimit struct {
	allow     []netip.Prefix
	slots     chan struct{}
	perSource int
	mu        sync.Mutex
	open      map[string]int
}

// NewConnLimit is a limit of maxConns connections (MaxConns when zero), at most MaxConnsPerSource of them from one address, for the addresses of the access list.
func NewConnLimit(allow []netip.Prefix, maxConns int) *ConnLimit {
	if maxConns <= 0 {
		maxConns = MaxConns
	}
	return newConnLimit(allow, maxConns, MaxConnsPerSource)
}

func newConnLimit(allow []netip.Prefix, maxConns, perSource int) *ConnLimit {
	return &ConnLimit{allow: allow, slots: make(chan struct{}, maxConns), perSource: perSource, open: map[string]int{}}
}

// Listener wraps a listener so that a connection from outside the access list is closed as soon as it is accepted, before any TLS
// handshake costs anything, and so that one over the limit is closed at once.
func (b *ConnLimit) Listener(ln net.Listener) net.Listener {
	return &guardedListener{Listener: ln, ConnLimit: b}
}

type guardedListener struct {
	net.Listener
	*ConnLimit
}

func (b *ConnLimit) permitted(c net.Conn) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}, false
	}
	a := ap.Addr().Unmap()
	for _, p := range b.allow {
		if p.Contains(a) {
			return a, true
		}
	}
	// from the address it goes to: the SBC itself, whose console asks whether the interface answers. A request still has to come from the list, and to log in
	if l, err := netip.ParseAddrPort(c.LocalAddr().String()); err == nil && l.Addr().Unmap() == a {
		return a, true
	}
	return netip.Addr{}, false
}

func (l *guardedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		a, ok := l.permitted(c)
		if !ok {
			_ = c.Close()
			continue
		}
		key := sourceKey(a)
		l.mu.Lock()
		if l.open[key] >= l.perSource {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		select {
		case l.slots <- struct{}{}:
			l.open[key]++
			l.mu.Unlock()
			return &guardedConn{Conn: c, b: l.ConnLimit, key: key}, nil
		default:
			l.mu.Unlock()
			_ = c.Close()
		}
	}
}

type guardedConn struct {
	net.Conn
	b    *ConnLimit
	key  string
	once sync.Once
}

func (c *guardedConn) Close() error {
	c.once.Do(func() {
		c.b.mu.Lock()
		if c.b.open[c.key]--; c.b.open[c.key] <= 0 {
			delete(c.b.open, c.key)
		}
		c.b.mu.Unlock()
		<-c.b.slots
	})
	return c.Conn.Close()
}
