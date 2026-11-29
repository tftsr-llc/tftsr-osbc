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
// running the service, closed to others and not writable by its group (mode 0600 or 0640).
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
	case fi.Mode().Perm()&0o007 != 0 || fi.Mode().Perm()&0o020 != 0:
		return tls.Certificate{}, fmt.Errorf("api: private key %s (mode %04o) can be used by others or written by its group; use 0600 or 0640", keyFile, fi.Mode().Perm())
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

// NewListener wraps a listener so that a connection from outside the access list is closed as soon as it is accepted, before any TLS
// handshake costs anything, and so that no more than maxConns (MaxConns when zero) are open at once, and no more than MaxConnsPerSource
// from one address; one more is closed at once.
func NewListener(ln net.Listener, allow []netip.Prefix, maxConns int) net.Listener {
	if maxConns <= 0 {
		maxConns = MaxConns
	}
	return newGuard(ln, allow, maxConns, MaxConnsPerSource)
}

func newGuard(ln net.Listener, allow []netip.Prefix, maxConns, perSource int) net.Listener {
	return &guardedListener{Listener: ln, allow: allow, slots: make(chan struct{}, maxConns), perSource: perSource, open: map[string]int{}}
}

type guardedListener struct {
	net.Listener
	allow     []netip.Prefix
	slots     chan struct{}
	perSource int
	mu        sync.Mutex
	open      map[string]int
}

func (l *guardedListener) permitted(c net.Conn) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}, false
	}
	a := ap.Addr().Unmap()
	for _, p := range l.allow {
		if p.Contains(a) {
			return a, true
		}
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
			return &guardedConn{Conn: c, l: l, key: key}, nil
		default:
			l.mu.Unlock()
			_ = c.Close()
		}
	}
}

type guardedConn struct {
	net.Conn
	l    *guardedListener
	key  string
	once sync.Once
}

func (c *guardedConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		if c.l.open[c.key]--; c.l.open[c.key] <= 0 {
			delete(c.l.open, c.key)
		}
		c.l.mu.Unlock()
		<-c.l.slots
	})
	return c.Conn.Close()
}
