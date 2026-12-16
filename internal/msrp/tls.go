// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"time"
)

// TLSConfig is what the relay needs for secure legs (MSRPS, RFC 4975 section 14): the certificate it presents, on connections it takes and on those it
// makes. The certificate that vouches for a peer is the leg's own (LegSpec.Roots): each leg has its authority, so a peer of one session cannot be taken for
// the peer of another.
type TLSConfig struct {
	Certificate tls.Certificate
	// MinVersion is the lowest protocol version offered: tls.VersionTLS12 (the default, and the lowest there is) or tls.VersionTLS13.
	MinVersion uint16
}

func (c *TLSConfig) minVersion() uint16 {
	if c.MinVersion == tls.VersionTLS13 {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// closeConn closes a peer's connection without waiting for the peer: a TLS connection says goodbye first, which can take seconds when the peer does not read,
// and whoever closes may hold a lock or be a request of the signalling service.
func closeConn(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		go func() { _ = tc.Close() }()
		return
	}
	_ = c.Close()
}

var errNoTLS = errors.New("msrp: no certificate to present: the relay has no TLS configuration")

// ServeTLS is Serve for a listener whose connections are TLS: the peers are asked for a certificate, and what it must chain to is decided when the first
// frame says which leg the connection is for (each leg has its own authority and its peer's address).
func (r *Relay) ServeTLS(ln net.Listener) error {
	if r.cfg.TLS == nil {
		_ = ln.Close()
		return errNoTLS
	}
	return r.Serve(tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{r.cfg.TLS.Certificate},
		MinVersion:   r.cfg.TLS.minVersion(),
		ClientAuth:   tls.RequireAnyClientCert, // verified against the leg's authority once the leg is known
	}))
}

// verifyPeer checks the certificate of a peer that connected: a chain to the roots, a certificate for a TLS peer, and the peer's address among the names in it.
// A certificate for servers only is taken from a peer that connects: public authorities issue no other, and it is the authority and the address that say who
// the peer is.
func verifyPeer(roots *x509.CertPool, st tls.ConnectionState, ip netip.Addr) error {
	if roots == nil || len(st.PeerCertificates) == 0 || !ip.IsValid() {
		return errors.New("no certificate to check")
	}
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	leaf := st.PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}); err != nil {
		return err
	}
	return leaf.VerifyHostname(ip.String())
}

// secureDial makes the connection of a leg the relay connects out on a TLS client connection and checks the peer's certificate against the leg's
// authority and the address connected to.
func (r *Relay) secureDial(c net.Conn, l *leg, host string) (net.Conn, error) {
	if r.cfg.TLS == nil || l.roots == nil {
		return nil, errNoTLS
	}
	tc := tls.Client(c, &tls.Config{
		RootCAs:      l.roots,
		ServerName:   host, // an address: the certificate must name it
		Certificates: []tls.Certificate{r.cfg.TLS.Certificate},
		MinVersion:   r.cfg.TLS.minVersion(),
	})
	ctx, cancel := context.WithTimeout(r.ctx, r.cfg.DialTimeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return tc, nil
}
