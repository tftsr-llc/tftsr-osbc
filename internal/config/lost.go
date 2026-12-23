// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// LoST routing (RFC 5222, the paid feature "lost"; docs/LOST.md). The section being present turns it on. Nothing renders it yet.
type LoST struct {
	// Servers are the LoST servers (ECRFs), asked in the order written: https, or http with InsecureHTTP.
	Servers []string `json:"servers"`
	// TLSContext names the TLS context whose CA file verifies the https servers; its certificate and key, if any, are presented to them.
	TLSContext string `json:"tls_context,omitempty"`
	// InsecureHTTP allows http servers: the caller's location then travels in the clear.
	InsecureHTTP bool `json:"insecure_http,omitempty"`
	// DereferenceHosts are the location servers, as host:port, whose https location URIs (location by reference, RFC 6753) the sidecar fetches when a
	// request carries no location by value. None: a location by reference is never fetched. They are verified against the ca_file of TLSContext.
	DereferenceHosts []string `json:"dereference_hosts,omitempty"`
	// Service is the service URN asked for when a call carries none (it was dialled as an emergency number).
	Service string `json:"service,omitempty"`
	// TimeoutMS is how long one server may take to answer.
	TimeoutMS int `json:"timeout_ms,omitempty"`
	// DefaultTrunk takes every call the LoST answer does not place.
	DefaultTrunk string `json:"default_trunk"`
	// MaxCacheSeconds caps how long an answer is kept.
	MaxCacheSeconds int `json:"max_cache_seconds,omitempty"`
	// Workers is how many processes of their own ask the sidecar: that many calls at most wait for an answer at once, a further one goes to the default
	// trunk without a query.
	Workers int `json:"workers,omitempty"`
}

// LoST defaults and bounds.
const (
	MaxLoSTServers          = 4
	MaxLoSTDereferenceHosts = 8
	MaxLoSTServerURL        = 512
	MaxLoSTURIs             = 16
	MaxLoSTURILen           = 255
	MaxLoSTServiceLen       = 128
	MinLoSTTimeoutMS        = 100
	DefaultLoSTTimeoutMS    = 800
	MaxLoSTTimeoutMS        = 1500
	DefaultLoSTCacheSeconds = 3600
	MaxLoSTCacheSeconds     = 86400
	EmergencyURIKeep        = "keep"
	EmergencyURIRewrite     = "rewrite"
	DefaultLoSTWorkers      = 16
	MaxLoSTWorkers          = 64
)

// Timeout is how long one server may take, applying the default.
func (l LoST) Timeout() time.Duration {
	return time.Duration(orDefault(l.TimeoutMS, DefaultLoSTTimeoutMS)) * time.Millisecond
}

// WorkerCount is how many LoST workers there are, applying the default.
func (l LoST) WorkerCount() int { return orDefault(l.Workers, DefaultLoSTWorkers) }

// MaxCache is the cap on how long an answer is kept, applying the default.
func (l LoST) MaxCache() time.Duration {
	return time.Duration(orDefault(l.MaxCacheSeconds, DefaultLoSTCacheSeconds)) * time.Second
}

// The allow-lists. A server address has a scheme, a host, an optional port and a plain path, so no credentials, query, fragment, escape, space or
// quoting can be written; a LoST URI is a SIP or SIPS URI with an optional user, a host, an optional port and plain parameters.
var (
	lostServerRe   = regexp.MustCompile(`^(https?)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?(/[A-Za-z0-9._~/-]*)?$`)
	lostLocationRe = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})$`)
	lostURIRe      = regexp.MustCompile(`^(sips?):(?:([A-Za-z0-9._~+-]+)@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?((?:;[A-Za-z0-9._-]+(?:=[A-Za-z0-9._-]+)?)*)$`)
	lostServiceRe  = regexp.MustCompile(`^urn:service:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$`)
)

// lostHost returns the host of a matched address in the form it is compared in, and its IP address when it is a literal. Brackets are for IPv6 alone.
func lostHost(h string) (string, net.IP, bool) {
	if inner, ok := strings.CutPrefix(h, "["); ok {
		inner = strings.TrimSuffix(inner, "]")
		ip := net.ParseIP(inner)
		if ip == nil || !strings.Contains(inner, ":") || !usableIP(inner, true) {
			return "", nil, false
		}
		return "[" + ip.String() + "]", ip, true
	}
	if !validHost(h, true) {
		return "", nil, false
	}
	return strings.ToLower(CanonicalHost(h)), net.ParseIP(h), true
}

// lostPort reads an optional port: "" is the default, anything else a port written in its plain form.
func lostPort(p, def string) (string, bool) {
	if p == "" {
		return def, true
	}
	n, err := strconv.Atoi(p)
	return p, err == nil && validPort(n) && strconv.Itoa(n) == p
}

// The cloud metadata services that are not on a link-local address, in the form lostHost writes them. A host name that resolves to such an address
// is not seen here: whatever dials a server has to check the address it connects to.
var lostMetadata = []string{"[fd00:ec2::254]", "100.100.100.200", "168.63.129.16", "metadata.google.internal"}

// lostServer checks one server address and returns its scheme and the form two spellings of one address share. A server on this host, on a
// link-local address or at a cloud metadata service is refused: the sidecar listens on the first, and a query must not reach the others. A path
// with empty or dot segments is refused, so that one server cannot be written in several ways.
func lostServer(s string) (scheme, key string, ok bool) {
	m := lostServerRe.FindStringSubmatch(s)
	if m == nil || len(s) > MaxLoSTServerURL {
		return "", "", false
	}
	host, ip, ok := lostHost(m[2])
	if !ok || (ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast())) || host == "localhost" || strings.HasSuffix(host, ".localhost") || slices.Contains(lostMetadata, host) {
		return "", "", false
	}
	def := "443"
	if m[1] == "http" {
		def = "80"
	}
	port, ok := lostPort(m[3], def)
	path := strings.TrimSuffix(m[4], "/")
	if path != "" && slices.ContainsFunc(strings.Split(path[1:], "/"), func(p string) bool { return p == "" || p == "." || p == ".." }) {
		return "", "", false
	}
	return m[1], m[1] + "://" + host + ":" + port + path, ok
}

// lostLocationHost checks a location server written host:port and returns the form two spellings share. The same hosts are refused as for an ECRF.
func lostLocationHost(s string) (string, bool) {
	m := lostLocationRe.FindStringSubmatch(s)
	if m == nil || len(s) > MaxLoSTServerURL {
		return "", false
	}
	host, ip, ok := lostHost(m[1])
	if !ok || (ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast())) || host == "localhost" || strings.HasSuffix(host, ".localhost") || slices.Contains(lostMetadata, host) {
		return "", false
	}
	port, ok := lostPort(m[2], "")
	return host + ":" + port, ok && port != ""
}

// lostURIKey checks a LoST URI and returns the form two spellings of one URI share (RFC 3261 19.1.4: the host and the parameters without regard to
// case, the parameters in any order; the user part as it is written).
func lostURIKey(s string) (string, bool) {
	m := lostURIRe.FindStringSubmatch(s)
	if m == nil || len(s) > MaxLoSTURILen {
		return "", false
	}
	host, _, ok := lostHost(m[3])
	if !ok {
		return "", false
	}
	port, ok := lostPort(m[4], "")
	if !ok {
		return "", false
	}
	var params, names []string
	if m[5] != "" {
		for _, p := range strings.Split(strings.ToLower(m[5][1:]), ";") {
			name, _, _ := strings.Cut(p, "=")
			if slices.Contains(names, name) {
				return "", false
			}
			names, params = append(names, name), append(params, p)
		}
	}
	slices.Sort(params)
	return m[1] + ":" + m[2] + "@" + host + ":" + port + ";" + strings.Join(params, ";"), true
}

// validateLoST checks the section and the trunk fields that belong to it. Call it after the trunks, the emergency class and the TLS contexts have
// been checked. A refused value is not repeated in the message: it may hold a password.
func (c Config) validateLoST() error {
	l := c.LoST
	if l == nil {
		for _, t := range c.Trunks {
			if len(t.LoSTURIs) != 0 || t.EmergencyRequestURI != "" {
				return bad("trunk %q: lost_uris and emergency_request_uri need LoST routing (a lost section)", t.Name)
			}
			if t.EmergencyByRules {
				return bad("trunk %q: emergency_by_rules needs LoST routing (a lost section): without it every emergency call follows the rules", t.Name)
			}
		}
		return nil
	}
	if c.Emergency == nil {
		return bad("lost: LoST routing needs the emergency class (an emergency section)")
	}
	if n := len(l.Servers); n == 0 || n > MaxLoSTServers {
		return bad("lost: servers needs 1 to %d server addresses", MaxLoSTServers)
	}
	https := false
	seen := map[string]bool{}
	for i, s := range l.Servers {
		scheme, key, ok := lostServer(s)
		if !ok {
			return bad("lost: server %d must be an https address of at most %d characters: a host (not this one, not link-local), an optional port and a plain path, "+
				"with no credentials, query or fragment", i+1, MaxLoSTServerURL)
		}
		if scheme == "http" && !l.InsecureHTTP {
			return bad("lost: server %d uses http, which sends the caller's location in the clear: it needs insecure_http", i+1)
		}
		if seen[key] {
			return bad("lost: server %d is listed twice", i+1)
		}
		seen[key], https = true, https || scheme == "https"
	}
	if len(l.DereferenceHosts) > MaxLoSTDereferenceHosts {
		return bad("lost: dereference_hosts has at most %d location servers", MaxLoSTDereferenceHosts)
	}
	seenLoc := map[string]bool{}
	for i, h := range l.DereferenceHosts {
		key, ok := lostLocationHost(h)
		if !ok {
			return bad("lost: dereference_hosts entry %d must be host:port of a location server (not this host, not link-local), with a port and nothing else", i+1)
		}
		if seenLoc[key] {
			return bad("lost: dereference_hosts entry %d is listed twice", i+1)
		}
		seenLoc[key] = true
	}
	if err := c.validateLoSTTLS(https || len(l.DereferenceHosts) > 0); err != nil {
		return err
	}
	switch {
	case l.Service != "" && (len(l.Service) > MaxLoSTServiceLen || !lostServiceRe.MatchString(l.Service)):
		return bad("lost: service must be a lower-case service URN (urn:service:sos) of at most %d characters", MaxLoSTServiceLen)
	case l.TimeoutMS != 0 && !inRange(l.TimeoutMS, MinLoSTTimeoutMS, MaxLoSTTimeoutMS):
		return bad("lost: timeout_ms must be %d to %d", MinLoSTTimeoutMS, MaxLoSTTimeoutMS)
	case l.MaxCacheSeconds != 0 && !inRange(l.MaxCacheSeconds, 1, MaxLoSTCacheSeconds):
		return bad("lost: max_cache_seconds must be 1 to %d", MaxLoSTCacheSeconds)
	case l.Workers != 0 && !inRange(l.Workers, 1, MaxLoSTWorkers):
		return bad("lost: workers must be 1 to %d", MaxLoSTWorkers)
	case !slices.ContainsFunc(c.Trunks, func(t Trunk) bool { return t.Name == l.DefaultTrunk }):
		return bad("lost: default_trunk must name a trunk: it takes every call the LoST answer does not place")
	}
	return c.validateLoSTTrunks()
}

func (c Config) validateLoSTTLS(https bool) error {
	name := c.LoST.TLSContext
	if !https {
		if name != "" {
			return bad("lost: tls_context is set but no server is https and there is no dereference host")
		}
		return nil
	}
	if name == "" {
		return bad("lost: an https server or a dereference host needs a tls_context, whose ca_file verifies it")
	}
	i := slices.IndexFunc(c.TLSContexts, func(t TLSContext) bool { return t.Name == name })
	if i < 0 {
		return bad("lost: tls_context does not name a defined tls context")
	}
	if c.TLSContexts[i].CAFile == "" {
		return bad("lost: tls context %q has no ca_file; the LoST servers must be verified against one", name)
	}
	return nil
}

func (c Config) validateLoSTTrunks() error {
	owner := map[string]string{} // URI key -> trunk
	for _, t := range c.Trunks {
		switch t.EmergencyRequestURI {
		case "", EmergencyURIKeep, EmergencyURIRewrite:
		default:
			return bad("trunk %q: emergency_request_uri must be %q or %q", t.Name, EmergencyURIKeep, EmergencyURIRewrite)
		}
		if t.EmergencyByRules {
			if err := c.selectableBySource(t); err != nil {
				return bad("trunk %q: emergency_by_rules: %v", t.Name, err)
			}
		}
		if len(t.LoSTURIs) > MaxLoSTURIs {
			return bad("trunk %q has more than %d lost_uris", t.Name, MaxLoSTURIs)
		}
		for i, u := range t.LoSTURIs {
			key, ok := lostURIKey(u)
			if !ok {
				return bad("trunk %q: lost_uris entry %d must be a sip: or sips: URI of at most %d characters (an optional user, a host, an optional port and "+
					"parameters; no password, headers or escapes)", t.Name, i+1, MaxLoSTURILen)
			}
			if other, dup := owner[key]; dup {
				return bad("trunk %q: lost_uris entry %d is already a URI of trunk %q: an answer must lead to one trunk", t.Name, i+1, other)
			}
			owner[key] = t.Name
		}
	}
	return nil
}
