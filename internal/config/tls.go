// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// MaxTLSContexts bounds Config.TLSContexts.
const MaxTLSContexts = 16

// tlsFileRe is the only shape a certificate, key or CA file reference may take: a plain file name with a known extension directly in
// /etc/osbc/tls (no subdirectory, no "..", nothing a config file or a shell would read specially). The files are placed there by the
// operator; their content never travels through the configuration, an export or an API response.
var tlsFileRe = regexp.MustCompile(`^/etc/osbc/tls/[A-Za-z0-9][A-Za-z0-9._-]{0,95}\.(pem|crt|key)$`)

// TLSContext names a set of certificate files and a policy. The SIP TLS listener and each TLS trunk point at one by name. Every file is
// a path under /etc/osbc/tls; the private key is only ever a path.
type TLSContext struct {
	Name string `json:"name"`
	// CertificateFile and PrivateKeyFile are the identity the SBC presents (PEM; the certificate file holds the chain, leaf first). Both
	// or neither: a context without an identity can only verify a trunk's certificate, the SBC then presents none to that trunk.
	CertificateFile string `json:"certificate_file,omitempty"`
	PrivateKeyFile  string `json:"private_key_file,omitempty"`
	// CAFile is the PEM bundle of the certificate authorities that sign the certificates of the peers (a trunk's server certificate,
	// or the clients of the listener). A TLS trunk's context needs one: there is no fallback to the system's CA bundle. The name in
	// a trunk's certificate name is checked by a probe before a call, but a connection can be replaced between the probe and the call, so the CA file still binds a trunk to its
	// peer: it must hold only that peer's authority, and trunks of different peers may not share one.
	CAFile string `json:"ca_file,omitempty"`
	// MinVersion is "1.2" (the default) or "1.3". Older protocol versions are never offered.
	MinVersion string `json:"min_version,omitempty"`
	// VerifyClient is the listener's client-certificate policy: "off" (the default), "optional" (a certificate is not required, but if
	// presented it must verify) or "required" (mutual TLS). It needs CAFile.
	VerifyClient string `json:"verify_client,omitempty"`
	// CRLURLs are the addresses the SBC fetches the certificate revocation lists of CAFile's authorities from (http or https; every authority needs one).
	// Only these are ever fetched, never an address a certificate names. The lists are refreshed every 6 hours; while there is a good list, a revoked
	// certificate is refused, and without one the context is not checked and a major alarm says so.
	CRLURLs []string `json:"crl_urls,omitempty"`
	// OCSPURL is the responder the SBC asks whether the peer certificates in OCSPCertFiles are revoked (http or https). Only this address is ever used, never
	// one a certificate names. OCSPCertFiles are the peers' certificates (PEM, issued by an authority of CAFile) the SBC checks: a certificate that is not
	// listed is not checked by OCSP. An answer is asked for every 6 hours; a revoked certificate is refused, an answer that has ended refuses the peer, and
	// with no answer kept the peer is let through and a major alarm says so.
	OCSPURL       string   `json:"ocsp_url,omitempty"`
	OCSPCertFiles []string `json:"ocsp_cert_files,omitempty"`
}

// MaxOCSPCerts bounds TLSContext.OCSPCertFiles.
const MaxOCSPCerts = 16

func (c TLSContext) validateOCSP() error {
	if c.OCSPURL == "" && len(c.OCSPCertFiles) == 0 {
		return nil
	}
	if c.OCSPURL == "" || len(c.OCSPCertFiles) == 0 {
		return bad("tls context %q: ocsp_url and ocsp_cert_files go together", c.Name)
	}
	if c.CAFile == "" {
		return bad("tls context %q: ocsp needs a ca_file (the answers must be signed by one of its authorities)", c.Name)
	}
	if u, err := url.Parse(c.OCSPURL); err != nil || len(c.OCSPURL) > MaxCRLURL || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(c.OCSPURL, " \t\r\n\\<>\"") {
		return bad("tls context %q: ocsp_url must be an http or https address of at most %d characters, with a host and no credentials, query or fragment (an address is public: nothing secret goes in it)", c.Name, MaxCRLURL)
	}
	if len(c.OCSPCertFiles) > MaxOCSPCerts {
		return bad("tls context %q: more than %d ocsp_cert_files", c.Name, MaxOCSPCerts)
	}
	seen := map[string]bool{}
	for _, f := range c.OCSPCertFiles {
		if !tlsFileRe.MatchString(f) || strings.Contains(f, "..") || strings.HasSuffix(f, ".key") {
			return bad("tls context %q: an ocsp_cert_file must be a certificate file directly in /etc/osbc/tls with the extension .pem or .crt", c.Name)
		}
		if f == c.CAFile || f == c.CertificateFile {
			return bad("tls context %q: an ocsp_cert_file is a peer's certificate, not the context's CA file or its own certificate", c.Name)
		}
		if seen[f] {
			return bad("tls context %q: ocsp_cert_file %q is listed twice", c.Name, f)
		}
		seen[f] = true
	}
	return nil
}

// MaxCRLURLs bounds TLSContext.CRLURLs; MaxCRLURL is the longest address.
const (
	MaxCRLURLs = 16
	MaxCRLURL  = 512
)

func (c TLSContext) validateCRL() error {
	if len(c.CRLURLs) == 0 {
		return nil
	}
	if c.CAFile == "" {
		return bad("tls context %q: crl_urls need a ca_file (the lists are checked against its authorities)", c.Name)
	}
	if len(c.CRLURLs) > MaxCRLURLs {
		return bad("tls context %q: more than %d crl_urls", c.Name, MaxCRLURLs)
	}
	seen := map[string]bool{}
	for _, s := range c.CRLURLs {
		u, err := url.Parse(s)
		if err != nil || len(s) > MaxCRLURL || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(s, " \t\r\n\\<>\"") {
			return bad("tls context %q: a crl_url must be an http or https address of at most %d characters, with a host and no credentials, query or fragment (an address is public: nothing secret goes in it)", c.Name, MaxCRLURL)
		}
		if seen[s] {
			return bad("tls context %q: crl_url %q is listed twice", c.Name, s)
		}
		seen[s] = true
	}
	return nil
}

// MinTLSVersion returns the minimum protocol version, applying the default.
func (c TLSContext) MinTLSVersion() string {
	if c.MinVersion == "" {
		return "1.2"
	}
	return c.MinVersion
}

// ClientVerification returns the client-certificate policy, applying the default.
func (c TLSContext) ClientVerification() string {
	if c.VerifyClient == "" {
		return "off"
	}
	return c.VerifyClient
}

// HasIdentity reports whether the context carries a certificate and key for the SBC to present.
func (c TLSContext) HasIdentity() bool { return c.CertificateFile != "" && c.PrivateKeyFile != "" }

func (c TLSContext) validate() error {
	if !nameRe.MatchString(c.Name) {
		return bad("tls context name must match %s", nameRe)
	}
	for _, f := range []struct{ what, path string }{{"certificate_file", c.CertificateFile}, {"private_key_file", c.PrivateKeyFile}, {"ca_file", c.CAFile}} {
		if f.path == "" {
			continue
		}
		if !tlsFileRe.MatchString(f.path) || strings.Contains(f.path, "..") {
			return bad("tls context %q: %s must be a file directly in /etc/osbc/tls with the extension .pem, .crt or .key (a path, never key material)", c.Name, f.what)
		}
		// The private key is the only file that may carry the .key extension, and nothing else may point at it: a later
		// feature that serves or exports a certificate or CA file must never be able to serve a key.
		if isKey := strings.HasSuffix(f.path, ".key"); isKey != (f.what == "private_key_file") {
			return bad("tls context %q: %s must not use the .key extension, and private_key_file must", c.Name, f.what)
		}
	}
	if (c.CertificateFile == "") != (c.PrivateKeyFile == "") {
		return bad("tls context %q: certificate_file and private_key_file go together", c.Name)
	}
	if c.CertificateFile != "" && c.CertificateFile == c.PrivateKeyFile {
		return bad("tls context %q: the certificate and the private key must be different files", c.Name)
	}
	switch c.MinVersion {
	case "", "1.2", "1.3":
	default:
		return bad("tls context %q: min_version must be 1.2 or 1.3", c.Name)
	}
	switch c.VerifyClient {
	case "", "off":
	case "optional", "required":
		if c.CAFile == "" {
			return bad("tls context %q: verify_client %q needs a ca_file to verify the client certificates against", c.Name, c.VerifyClient)
		}
	default:
		return bad("tls context %q: verify_client must be off, optional or required", c.Name)
	}
	if err := c.validateCRL(); err != nil {
		return err
	}
	return c.validateOCSP()
}

// validateTLS checks the contexts and everything that refers to one: the listener and the TLS trunks.
func (c Config) validateTLS() error {
	if len(c.TLSContexts) > MaxTLSContexts {
		return bad("more than %d tls contexts", MaxTLSContexts)
	}
	contexts := map[string]TLSContext{}
	for _, tc := range c.TLSContexts {
		if err := tc.validate(); err != nil {
			return err
		}
		if _, dup := contexts[tc.Name]; dup {
			return bad("duplicate tls context name %q", tc.Name)
		}
		contexts[tc.Name] = tc
	}
	l := c.Listen
	switch {
	case l.TLSPort != 0 && l.TLSContext == "":
		return bad("listen tls_port needs a tls_context")
	case l.TLSPort == 0 && l.TLSContext != "":
		return bad("listen tls_context is set but tls_port is 0")
	case l.TLSContext != "":
		tc, ok := contexts[l.TLSContext]
		if !ok {
			return bad("listen tls_context does not name a defined tls context")
		}
		if !tc.HasIdentity() {
			return bad("listen tls_context %q has no certificate and key: the listener must present one", l.TLSContext)
		}
	}
	for _, tc := range c.TLSContexts {
		if tc.ClientVerification() != "off" && tc.Name != l.TLSContext {
			return bad("tls context %q sets verify_client but the listener does not use it; it would be ignored", tc.Name)
		}
	}
	for _, tc := range c.TLSContexts {
		if tc.OCSPURL == "" {
			continue
		}
		used := slices.ContainsFunc(c.Trunks, func(t Trunk) bool { return t.Transport == "tls" && t.TLSContext == tc.Name })
		if !used {
			return bad("tls context %q has ocsp_url, which only the certificate check of a TLS trunk applies: no TLS trunk uses the context (the client certificates of the listener are not checked by OCSP)", tc.Name)
		}
	}
	for _, t := range c.Trunks {
		switch t.MediaSecurity {
		case "", "off":
		case "optional", "required":
			if t.Transport != "tls" {
				return bad("trunk %q: media_security %s needs transport tls (SDES keys travel in the SDP, which must be encrypted)", t.Name, t.MediaSecurity)
			}
		default:
			return bad("trunk %q: media_security must be off, optional or required (or left out)", t.Name)
		}
	}
	nameContext := map[string]string{} // the server name a TLS trunk sends -> its context
	caPeer := map[string]string{}      // a CA file a TLS trunk trusts -> the peer it is used for (its name, or its address)
	for _, t := range c.Trunks {
		if t.Transport != "tls" {
			if t.TLSContext != "" || t.TLSServerName != "" {
				return bad("trunk %q sets TLS options but its transport is %s", t.Name, t.Transport)
			}
			continue
		}
		if l.TLSPort == 0 {
			return bad("trunk %q uses tls: Kamailio opens an outgoing TLS connection from its own TLS listening socket, so listen.tls_port and tls_context are required", t.Name)
		}
		if t.TLSContext == "" {
			return bad("trunk %q uses tls and needs a tls_context", t.Name)
		}
		if _, ok := contexts[t.TLSContext]; !ok {
			return bad("trunk %q tls_context does not name a defined tls context", t.Name)
		}
		if tc := contexts[t.TLSContext]; tc.CAFile == "" {
			return bad("trunk %q: tls context %q has no ca_file; a TLS trunk must say which authorities to trust", t.Name, t.TLSContext)
		}
		if t.TLSServerName != "" && !validHost(t.TLSServerName, false) {
			return bad("trunk %q tls_server_name must be a non-loopback host name or IP address", t.Name)
		}
		// The renderer labels a trunk that sends no name <trunk>.trunk.invalid: nothing in that zone may be a real name.
		for _, h := range []string{t.Host, t.TLSServerName} {
			if strings.HasSuffix(strings.ToLower(h), ".invalid") {
				return bad("trunk %q: a host or tls_server_name ending in .invalid is reserved for generated profile labels", t.Name)
			}
		}
		// Kamailio picks the client profile by the name the connection sends, so one name cannot lead to two contexts.
		if n := t.TLSName(); n != "" {
			if other, ok := nameContext[n]; ok && other != t.TLSContext {
				return bad("trunk %q sends the server name %q with the tls context %q, but another trunk sends it with %q: Kamailio could not tell the two profiles apart", t.Name, n, t.TLSContext, other)
			}
			nameContext[n] = t.TLSContext
		}
		// The CA file is what ties a trunk to its peer on a connection the name check has not seen: trunks of different peers
		// (a different name, or a different address when there is none) must not trust the same CA file.
		peer := t.TLSName()
		if peer == "" {
			peer = "address " + CanonicalHost(t.Host)
		}
		if ca := contexts[t.TLSContext].CAFile; ca != "" {
			if other, ok := caPeer[ca]; ok && other != peer {
				return bad("trunk %q and another trunk (%s) trust the same ca_file but are different peers: a connection replaced after the name check is only caught by the CA file, so give each peer its own", t.Name, other)
			}
			caPeer[ca] = peer
		}
	}
	return nil
}

// TLSName is the server name a TLS trunk's connection carries (SNI), and the name Kamailio selects its client profile
// by: tls_server_name, else the trunk's host, in lower case. It is empty for a trunk that is not TLS and for an IP address, which is
// not a server name (RFC 6066).
func (t Trunk) TLSName() string {
	if t.Transport != "tls" {
		return ""
	}
	name := t.TLSServerName
	if name == "" {
		name = t.Host
	}
	if net.ParseIP(name) != nil {
		return ""
	}
	// Names compare without regard to case (DNS, and Kamailio's profile lookup), so they are kept in one form.
	return strings.ToLower(name)
}
