// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"
)

// Reason says why a Decision holds a trunk or does not. It never carries a server's text.
type Reason int

// The reasons. All but ReasonRouted send the call to the default trunk.
const (
	ReasonRouted            Reason = iota + 1
	ReasonNoLocation               // the request carries none
	ReasonBadLocation              // it carries one that cannot be read
	ReasonByReference              // only by reference
	ReasonRoutingNotAllowed        // Geolocation-Routing: no
	ReasonBadService               // not an emergency service URN
	ReasonTimeout                  // no answer within the budget
	ReasonUnreachable              // no server could be asked
	ReasonServerError              // the server reports a failure of its own
	ReasonRedirect                 // redirects are not followed
	ReasonBadResponse              // not a usable LoST response
	ReasonRejected                 // the server has no mapping for this query
	ReasonUnmappedURI              // no URI of the mapping is a configured one
	ReasonOverload                 // too many queries in flight
)

var reasonNames = [...]string{"unknown", "routed", "no-location", "bad-location", "by-reference", "routing-not-allowed", "bad-service",
	"timeout", "unreachable", "server-error", "redirect", "bad-response", "rejected", "unmapped-uri", "overload"}

// String is the name used in counters and call logs.
func (r Reason) String() string {
	if r < 0 || int(r) >= len(reasonNames) {
		return reasonNames[0]
	}
	return reasonNames[r]
}

// Source says where the mapping of a Decision came from.
type Source int

// The sources.
const (
	SourceNone Source = iota
	SourceServer
	SourceCache
	SourceStale // expired, used because no server answered
)

// Decision is the whole answer of Route: a configured trunk's name or the reason there is none. Its fields are private and only this
// package sets them, so nothing a server sends can become a next hop.
type Decision struct {
	trunk  string
	reason Reason
	source Source
}

// Trunk is the name of the configured trunk the call goes to.
func (d Decision) Trunk() (string, bool) { return d.trunk, d.trunk != "" }

// Reason is ReasonRouted exactly when Trunk has one.
func (d Decision) Reason() Reason { return d.reason }

// Source is SourceNone when no mapping was used.
func (d Decision) Source() Source { return d.source }

// Config of a Router. Zero durations and counts take the defaults.
type Config struct {
	Servers []string            // LoST URLs, in the order they are tried
	Trunks  map[string][]string // trunk name -> its lost_uris

	RootCAs           *x509.CertPool   // nil: the system's
	ClientCertificate *tls.Certificate // mutual TLS
	InsecureHTTP      bool             // allow http:// servers

	// DereferenceHosts are the location servers (host:port, https only) whose location URIs are fetched when a request has no location by value.
	// None: a location by reference is never fetched.
	DereferenceHosts []string
	MaxFetches       int // 16: location fetches under way at once, apart from the queries

	ServerTimeout   time.Duration // 800 ms; with several servers at most two thirds of TotalTimeout
	TotalTimeout    time.Duration // 1.5 s
	MaxInFlight     int           // 6000 different queries at once
	BreakerFailures int           // 3 in a row start a probe; a failed probe opens the server's breaker
	ProbeInterval   time.Duration // 2 s
	MaxCache        time.Duration // 1 h: the longest a mapping counts as fresh, NO-EXPIRATION included
	MaxStale        time.Duration // 1 h past expiry, only when no server answers; negative: never
	CacheEntries    int           // 10000

	// Observe, when set, is told of every query put to a server (never of the probes, which carry no location). It must not wait.
	Observe func(Exchange)

	allowAddr func(netip.Addr) bool // tests only: their server is on loopback
}

// Query is one call to route.
type Query struct {
	Service            string // the call's service URN, or the configured one
	CallID             string // emergency call identifier (NENA-STA-010), not the SIP Call-ID
	SIPCallID          string // the SIP Call-ID, for the record of the query only: it is not sent
	IncidentTrackingID string
	Message            Message
}

// Format keeps the location out of logs.
func (Query) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redacted) }

// LogValue does the same for log/slog.
func (Query) LogValue() slog.Value { return slog.StringValue(redacted) }

// Router routes emergency calls by location. It is safe for concurrent use.
type Router struct {
	observer        func(Exchange)
	trunks          map[string]string // normalized URI -> trunk name
	servers         []*server
	http            *http.Client
	locHTTP         *http.Client    // fetches location by reference: no client certificate
	derefHosts      map[string]bool // host:port in its one form
	fetching        chan struct{}   // the places of the fetches
	cache           *cache
	inFlight        chan struct{}
	serverTimeout   time.Duration
	totalTimeout    time.Duration
	probeInterval   time.Duration
	maxCache        time.Duration
	maxStale        time.Duration
	breakerFailures int

	mu         sync.Mutex
	flights    map[cacheKey]*flight  // the queries under way
	fetches    map[string]*locFlight // the fetches under way, by reference
	life       context.Context       // ends at Close: probes and queries stop
	end        context.CancelFunc
	background sync.WaitGroup

	// replaced by tests only
	now       func() time.Time
	allowAddr func(netip.Addr) bool
	resolve   func(context.Context, string) ([]netip.Addr, error)
}

func or[T int | time.Duration](v, def T) T {
	if v == 0 {
		return def
	}
	return v
}

// New checks the configuration and makes a Router. Close it to stop its probes.
func New(c Config) (*Router, error) {
	if min(c.ServerTimeout, c.TotalTimeout, c.ProbeInterval, c.MaxCache) < 0 || min(c.MaxInFlight, c.BreakerFailures, c.CacheEntries, c.MaxFetches) < 0 {
		return nil, errors.New("lost: only max_stale may be negative")
	}
	r := &Router{
		flights:         map[cacheKey]*flight{},
		fetches:         map[string]*locFlight{},
		fetching:        make(chan struct{}, or(c.MaxFetches, 16)),
		observer:        c.Observe,
		serverTimeout:   or(c.ServerTimeout, 800*time.Millisecond),
		totalTimeout:    or(c.TotalTimeout, 1500*time.Millisecond),
		probeInterval:   or(c.ProbeInterval, 2*time.Second),
		maxCache:        or(c.MaxCache, time.Hour),
		maxStale:        or(c.MaxStale, time.Hour),
		breakerFailures: or(c.BreakerFailures, 3),
		cache:           newCache(or(c.CacheEntries, 10000)),
		inFlight:        make(chan struct{}, or(c.MaxInFlight, 6000)),
		now:             time.Now,
		allowAddr:       c.allowAddr,
		resolve:         lookup,
	}
	// a second server must have time left: one that answers too late for that is given up on
	if len(c.Servers) > 1 {
		r.serverTimeout = min(r.serverTimeout, r.totalTimeout*2/3)
	}
	if r.allowAddr == nil {
		r.allowAddr = func(a netip.Addr) bool { return !forbiddenAddr(a) }
	}
	var err error
	if r.servers, err = servers(c.Servers, c.InsecureHTTP, r.allowAddr); err != nil {
		return nil, err
	}
	if r.trunks, err = trunkTable(c.Trunks); err != nil {
		return nil, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.RootCAs}
	if c.ClientCertificate != nil {
		tc.Certificates = []tls.Certificate{*c.ClientCertificate}
	}
	r.http = r.client(tc)
	if r.derefHosts, err = derefTable(c.DereferenceHosts); err != nil {
		return nil, err
	}
	// a location server is not the ECRF: it does not get the client certificate that names this SBC
	r.locHTTP = r.client(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.RootCAs})
	r.life, r.end = context.WithCancel(context.Background())
	return r, nil
}

// client makes an HTTP client that dials only what dial allows and follows no redirect.
func (r *Router) client(tc *tls.Config) *http.Client {
	return &http.Client{
		Transport: &http.Transport{ // no Proxy: the query goes where the configuration says
			DialContext:            r.dial,
			TLSClientConfig:        tc,
			TLSHandshakeTimeout:    r.serverTimeout * 2, // the transport dials on after the request gave up; longer, so that the request's own deadline says "timeout" first
			MaxConnsPerHost:        cap(r.inFlight) + 1, // and one for the probe
			MaxIdleConnsPerHost:    min(cap(r.inFlight), 256),
			IdleConnTimeout:        30 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
			DisableCompression:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func servers(urls []string, insecure bool, allow func(netip.Addr) bool) ([]*server, error) {
	if len(urls) == 0 {
		return nil, errors.New("lost: no server")
	}
	out := make([]*server, 0, len(urls))
	for _, s := range urls {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, errors.New("lost: a server must be an https URL with a host and no credentials or fragment")
		}
		if u.Scheme == "http" && !insecure {
			return nil, errors.New("lost: an http server needs insecure_http")
		}
		if a, err := netip.ParseAddr(u.Hostname()); err == nil && !allow(a.Unmap()) {
			return nil, errors.New("lost: a server's address is one that is never dialled (loopback, link-local, unspecified, multicast)")
		}
		out = append(out, &server{url: u.String()})
	}
	return out, nil
}

// trunkTable turns trunk -> URIs into normalized URI -> trunk.
func trunkTable(trunks map[string][]string) (map[string]string, error) {
	names := make([]string, 0, len(trunks))
	for name := range trunks {
		names = append(names, name)
	}
	slices.Sort(names) // the same error for the same table
	out := map[string]string{}
	for _, name := range names {
		if name == "" {
			return nil, errors.New("lost: a trunk has no name")
		}
		for _, uri := range trunks[name] {
			n, err := NormalizeURI(uri)
			if err != nil {
				return nil, fmt.Errorf("lost: trunk %q: %q: %w", name, uri, err)
			}
			if other, ok := out[n]; ok && other != name {
				return nil, fmt.Errorf("lost: trunks %q and %q both have %q", other, name, uri)
			}
			out[n] = name
		}
	}
	return out, nil
}

// Close stops the probes and queries and drops the idle connections.
func (r *Router) Close() {
	r.mu.Lock()
	r.end() // under mu: nothing is started after this
	r.mu.Unlock()
	r.background.Wait()
	r.http.CloseIdleConnections()
	r.locHTTP.CloseIdleConnections()
}

// Unavailable is the number of servers that calls are passing by: their circuit breaker is open, or they are too slow.
func (r *Router) Unavailable() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, s := range r.servers {
		if s.open || len(s.timeouts) >= r.breakerFailures {
			n++
		}
	}
	return n
}

// Route answers where a call goes: from an unexpired cache entry, else from the servers, else from an entry that expired no longer than
// MaxStale ago. It always returns, within TotalTimeout and the context's own deadline.
func (r *Router) Route(ctx context.Context, q Query) Decision {
	ex, err := Extract(q.Message)
	switch {
	case errors.Is(err, ErrRoutingNotAllowed):
		return Decision{reason: ReasonRoutingNotAllowed}
	case err != nil:
		return Decision{reason: ReasonBadLocation}
	case ex.Location == nil && len(ex.References) > 0:
		ref, ok := r.derefTarget(ex.References)
		if !ok {
			return Decision{reason: ReasonByReference}
		}
		// the fetch and the query share one budget
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.totalTimeout)
		defer cancel()
		loc, err := r.fetchLocation(ctx, ref)
		if err != nil {
			return Decision{reason: reasonFor(err)}
		}
		ex.Location = &loc
	case ex.Location == nil:
		return Decision{reason: ReasonNoLocation}
	}
	service, err := canonicalService(q.Service)
	if err != nil {
		return Decision{reason: ReasonBadService}
	}
	key := keyOf(service, *ex.Location)
	old, cached := r.cache.get(key)
	if cached && r.now().Before(old.expires) {
		return r.decide(old.uris, SourceCache)
	}
	body, err := buildFindService(*ex.Location, service, q.CallID, q.IncidentTrackingID)
	if err != nil {
		return Decision{reason: ReasonBadService}
	}
	if r.observer != nil {
		ctx = context.WithValue(ctx, callKey{}, q)
	}
	out, err := r.query(ctx, key, body)
	switch {
	case err == nil:
		return r.decide(out.uris, SourceServer)
	case errors.Is(err, errRejected):
	case cached && r.now().Before(old.expires.Add(r.maxStale)):
		return r.decide(old.uris, SourceStale)
	}
	return Decision{reason: reasonFor(err)}
}

var errOverload = errors.New("too many queries in flight")

// flight is one query under way, shared by the calls that ask the same.
type flight struct {
	done chan struct{} // closed when out and err are set
	out  response
	err  error
}

// query waits, within the caller's own budget, for the answer to the query of this key.
func (r *Router) query(ctx context.Context, key cacheKey, body []byte) (response, error) {
	ctx, cancel := context.WithTimeout(ctx, r.totalTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return response{}, errTimeout
	}
	for {
		f, joined, err := r.join(ctx, key, body)
		if err != nil {
			return response{}, err
		}
		select {
		case <-f.done:
		case <-ctx.Done():
			return response{}, errTimeout
		}
		// a query joined late ran out of its starter's time, not of this caller's: ask again with what is left
		if !joined || !errors.Is(f.err, errTimeout) || ctx.Err() != nil {
			return f.out, f.err
		}
	}
}

// join returns the flight of this key (joined: one already under way), starting one unless too many queries are under way. The query does not end with the caller that
// started it, which others may be waiting on too: it has the total budget of its own, and what it learns goes into the cache.
func (r *Router) join(ctx context.Context, key cacheKey, body []byte) (f *flight, joined bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f, ok := r.flights[key]; ok {
		return f, true, nil
	}
	if r.life.Err() != nil {
		return nil, false, errUnreachable
	}
	select {
	case r.inFlight <- struct{}{}:
	default:
		return nil, false, errOverload
	}
	f = &flight{done: make(chan struct{})}
	r.flights[key] = f
	detached := context.WithoutCancel(ctx)
	r.background.Go(func() { r.fly(detached, key, body, f) })
	return f, false, nil
}

func (r *Router) fly(ctx context.Context, key cacheKey, body []byte, f *flight) {
	ctx, cancel := context.WithTimeout(ctx, r.totalTimeout)
	defer cancel()
	defer context.AfterFunc(r.life, cancel)() //nolint:contextcheck // Close ends a query under way
	// this goroutine reads a server's answer: a panic here would end the process, and every waiter needs the flight to end
	defer func() {
		if recover() != nil { // the value is dropped: it could quote the answer or the location
			f.err = errMalformed
		}
		r.mu.Lock()
		delete(r.flights, key)
		r.mu.Unlock()
		<-r.inFlight
		close(f.done)
	}()
	f.out, f.err = r.find(ctx, key, body)
	switch {
	case f.err == nil:
		r.store(key, f.out)
	case errors.Is(f.err, errRejected):
		r.cache.drop(key) // the server says the old mapping is wrong
	}
}

func reasonFor(err error) Reason {
	for _, m := range []struct {
		err    error
		reason Reason
	}{{errTimeout, ReasonTimeout}, {errServer, ReasonServerError}, {errRedirect, ReasonRedirect}, {errMalformed, ReasonBadResponse},
		{errRejected, ReasonRejected}, {errOverload, ReasonOverload}, {errBadReference, ReasonBadLocation}} {
		if errors.Is(err, m.err) {
			return m.reason
		}
	}
	return ReasonUnreachable
}

// store keeps an answer until it expires, at most maxCache; NO-CACHE and a time already past are not kept.
func (r *Router) store(k cacheKey, out response) {
	now := r.now()
	until := now.Add(r.maxCache)
	if !out.expires.noExpiry && out.expires.at.Before(until) {
		until = out.expires.at
	}
	if out.expires.noCache || !until.After(now) {
		r.cache.drop(k)
		return
	}
	r.cache.put(entry{key: k, uris: out.uris, expires: until})
}

// decide maps the first of the URIs that is configured to its trunk.
func (r *Router) decide(uris []string, source Source) Decision {
	for _, u := range uris {
		n, err := NormalizeURI(u)
		if err != nil {
			continue
		}
		if trunk, ok := r.trunks[n]; ok {
			return Decision{trunk: trunk, reason: ReasonRouted, source: source}
		}
	}
	return Decision{reason: ReasonUnmappedURI, source: source}
}
