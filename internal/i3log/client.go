// SPDX-License-Identifier: AGPL-3.0-only

package i3log

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/lost"
)

// MaxResponse bounds what is read of any answer: the ones this client uses (a Versions document, a logEventId) are small.
const MaxResponse = 64 << 10

const (
	defaultTimeout   = 5 * time.Second
	maxTimeout       = time.Minute
	defaultPolicyTTL = 10 * time.Minute
	maxRetryAfter    = time.Hour
	retryVersions    = time.Minute // after a failed read of Versions, no new read before this
)

// The reasons a send did not get an answer, for Result.Err (test with errors.Is). None of them carries a value from the event or the server.
var (
	ErrTimeout     = errors.New("i3log: the Logging Service did not answer in time")
	ErrUnreachable = errors.New("i3log: the Logging Service cannot be reached")
	ErrTLS         = errors.New("i3log: the TLS connection to the Logging Service failed")
	ErrAddress     = errors.New("i3log: the Logging Service's name has no address that may be dialled")
	ErrRedirect    = errors.New("i3log: the Logging Service answered with a redirect, which is not followed")
	ErrBadAnswer   = errors.New("i3log: the Logging Service's answer is not what was asked for")
)

// StatusError is an HTTP status the Logging Service answered that is not 201.
type StatusError struct{ Status int }

func (e *StatusError) Error() string {
	return fmt.Sprintf("i3log: the Logging Service answered %d", e.Status)
}

// Disposition says what the sender does with the event next.
type Disposition int

const (
	// Delivered: the Logging Service has the event (201). Delete it from the spool.
	Delivered Disposition = iota + 1
	// Retry: keep the event and try again later (after Result.RetryAfter when that is set): the service or the path is down or busy, refused this
	// client's credentials or signature, answered something unexpected, or is misconfigured in a way that a change of configuration can cure.
	Retry
	// Quarantine: the service refused the event itself (460 to 463) or it cannot be encoded: sending it again changes nothing. Keep it apart for
	// the operator, do not retry.
	Quarantine
)

func (d Disposition) String() string {
	switch d {
	case Delivered:
		return "delivered"
	case Retry:
		return "retry"
	case Quarantine:
		return "quarantine"
	}
	return "unknown"
}

// Result is the outcome of Send, for the spool and sender to act on. It carries no event content.
type Result struct {
	Disposition Disposition
	Status      int           // the HTTP status of the last request, 0 when there was no answer
	LogEventID  string        // from a 201, when the answer had a usable one
	Algorithm   string        // what the last request was signed with: "EdDSA" or "none"
	Resigned    bool          // Versions was read again and the event signed again after a 434 or 438
	RetryAfter  time.Duration // the service's Retry-After, at most an hour
	Err         error         // nil when Delivered
}

func (r Result) String() string {
	return fmt.Sprintf("i3log.Result{%s status=%d alg=%s resigned=%t}", r.Disposition, r.Status, r.Algorithm, r.Resigned)
}

// ClientConfig configures a Client for one Logging Service.
type ClientConfig struct {
	BaseURL           string           // https://host[:port]/path: LogEvents and Versions are below it
	InsecureHTTP      bool             // allow http:// (a lab); off by default
	RootCAs           *x509.CertPool   // nil: the system's
	ClientCertificate *tls.Certificate // mutual TLS
	Signer            *Signer          // nil: unsigned only
	RequireSigned     bool             // signing.mode require: never send an unsigned event (needs a Signer); false: sign when possible, else unsigned
	Timeout           time.Duration    // per request, 5 s; at most a minute
	PolicyTTL         time.Duration    // how long the Versions answer is trusted, 10 minutes

	allowAddr func(netip.Addr) bool // tests only: their server is on loopback
}

// Client talks to one Logging Service. It is safe for concurrent use.
type Client struct {
	base    string
	http    *http.Client
	signer  *Signer
	require bool
	timeout time.Duration
	ttl     time.Duration

	allowAddr func(netip.Addr) bool
	resolve   func(context.Context, string) ([]netip.Addr, error)
	now       func() time.Time

	fetch chan struct{} // holds the right to read Versions
	mu    sync.Mutex
	pol   Policy
	polAt time.Time
	gen   int // counts the Versions answers taken

	failAt  time.Time // the last failed read of Versions, and why
	failErr error
}

// NewClient checks the configuration and makes a Client. Close it to release its connections.
func NewClient(c ClientConfig) (*Client, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil || !visibleASCII(c.BaseURL, maxURILen) || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.Opaque != "" || strings.Contains(u.Hostname(), "%") {
		return nil, errors.New("i3log: the Logging Service URL must be scheme://host[:port]/path without credentials, query or fragment")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && c.InsecureHTTP:
	case u.Scheme == "http":
		return nil, errors.New("i3log: the Logging Service URL must be https (insecure_http allows http in a lab)")
	default:
		return nil, errors.New("i3log: the Logging Service URL must be https")
	}
	if c.RequireSigned && c.Signer == nil {
		return nil, errors.New("i3log: signing is required and there is no signer")
	}
	if c.Timeout < 0 || c.Timeout > maxTimeout || c.PolicyTTL < 0 {
		return nil, errors.New("i3log: the timeout is 0 (5 s) to a minute")
	}
	cl := &Client{
		base:      u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/"),
		signer:    c.Signer,
		require:   c.RequireSigned,
		timeout:   or(c.Timeout, defaultTimeout),
		ttl:       or(c.PolicyTTL, defaultPolicyTTL),
		allowAddr: c.allowAddr,
		resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		},
		now:   time.Now,
		fetch: make(chan struct{}, 1),
	}
	if cl.allowAddr == nil {
		cl.allowAddr = lost.Dialable
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.RootCAs}
	if c.ClientCertificate != nil {
		tc.Certificates = []tls.Certificate{*c.ClientCertificate}
	}
	cl.http = &http.Client{
		Transport: &http.Transport{ // no Proxy: the event goes where the configuration says
			DialContext:            cl.dial,
			TLSClientConfig:        tc,
			ForceAttemptHTTP2:      true,
			TLSHandshakeTimeout:    cl.timeout,
			ResponseHeaderTimeout:  cl.timeout,
			MaxConnsPerHost:        16,
			MaxIdleConnsPerHost:    8,
			IdleConnTimeout:        30 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
			DisableCompression:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return cl, nil
}

func or[T int | time.Duration](v, def T) T {
	if v == 0 {
		return def
	}
	return v
}

// Close drops the idle connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// dial resolves the name once, checks the addresses and connects to a checked one, so that a second answer of the name server cannot send the event
// somewhere else (the approach of internal/lost).
func (c *Client) dial(ctx context.Context, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout) // the transport keeps dialling after a request gave up
	defer cancel()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, ErrAddress
	}
	var addrs []netip.Addr
	if a, perr := netip.ParseAddr(host); perr == nil {
		addrs = []netip.Addr{a}
	} else if addrs, err = c.resolve(ctx, host); err != nil {
		return nil, ErrUnreachable
	}
	err = ErrAddress
	var d net.Dialer
	for _, a := range addrs {
		a = a.Unmap()
		if !c.allowAddr(a) {
			continue
		}
		var conn net.Conn
		if conn, err = d.DialContext(ctx, network, net.JoinHostPort(a.String(), port)); err == nil {
			return conn, nil
		}
	}
	return nil, err
}

// transportError names why a request got no answer. The text of the underlying error is not kept: it can hold addresses and names.
func transportError(ctx, reqCtx context.Context, err error) error {
	var cve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	var al tls.AlertError
	var rh tls.RecordHeaderError
	switch {
	case ctx.Err() != nil:
		return ctx.Err() // the caller gave up
	case errors.Is(reqCtx.Err(), context.DeadlineExceeded):
		return ErrTimeout
	case errors.Is(err, ErrAddress):
		return ErrAddress
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return ErrTimeout
	case errors.As(err, &cve) || errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci) || errors.As(err, &al) || errors.As(err, &rh) ||
		strings.Contains(err.Error(), "tls:"):
		return ErrTLS
	}
	return ErrUnreachable
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type answer struct {
	status     int
	body       []byte
	overflow   bool
	retryAfter time.Duration
}

// do makes one request and reads a bounded answer.
func (c *Client) do(ctx context.Context, method, path string, body []byte) (answer, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, c.base+path, rd)
	if err != nil {
		return answer{}, ErrUnreachable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "osbc-i3log")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return answer{}, transportError(ctx, reqCtx, err)
	}
	defer func() { _ = res.Body.Close() }()
	a := answer{status: res.StatusCode, retryAfter: parseRetryAfter(res.Header.Get("Retry-After"))}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return a, ErrRedirect // never followed
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, MaxResponse+1))
	if err != nil {
		return a, transportError(ctx, reqCtx, err)
	}
	if len(b) > MaxResponse {
		b, a.overflow = nil, true
	}
	a.body = b
	return a, nil
}

// parseRetryAfter reads the delta-seconds form, at most an hour; anything else is no hint.
func parseRetryAfter(s string) time.Duration {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || strings.TrimSpace(s) != s {
		return 0
	}
	return time.Duration(min(n, int(maxRetryAfter/time.Second))) * time.Second
}

// parseLogEventID reads logEventId from a 201 answer; "" when there is none that is usable (the event is logged all the same).
func parseLogEventID(b []byte) string {
	var d struct {
		ID string `json:"logEventId"`
	}
	if json.Unmarshal(b, &d) != nil || !visibleASCII(d.ID, maxIDLen) {
		return ""
	}
	return d.ID
}

// Versions reads the Logging Service's Versions answer and takes it as the policy in force.
func (c *Client) Versions(ctx context.Context) (Policy, error) {
	select {
	case c.fetch <- struct{}{}:
		defer func() { <-c.fetch }()
	case <-ctx.Done():
		return Policy{}, ctx.Err()
	}
	return c.readVersions(ctx)
}

func (c *Client) readVersions(ctx context.Context) (Policy, error) {
	p, err := c.readVersions1(ctx)
	if err != nil && ctx.Err() == nil {
		c.mu.Lock()
		c.failAt, c.failErr = c.now(), err
		c.mu.Unlock()
	}
	return p, err
}

func (c *Client) readVersions1(ctx context.Context) (Policy, error) {
	a, err := c.do(ctx, http.MethodGet, "/Versions", nil)
	if err != nil {
		return Policy{}, err
	}
	if a.status != http.StatusOK {
		return Policy{}, &StatusError{a.status}
	}
	if a.overflow {
		return Policy{}, ErrBadAnswer
	}
	p, err := ParseVersions(a.body)
	if err != nil {
		return Policy{}, err
	}
	c.mu.Lock()
	c.pol, c.polAt = p, c.now()
	c.gen++
	c.failErr = nil
	c.mu.Unlock()
	return p, nil
}

// policy returns the policy in force, read again when it is older than its lifetime or when sawGen (the generation a failed request used) is still
// the current one and force is set: a concurrent send that already read Versions again is not repeated.
func (c *Client) policy(ctx context.Context, force bool, sawGen int) (Policy, int, error) {
	c.mu.Lock()
	p, fresh, gen := c.pol, c.pol.Algorithms != nil && c.now().Sub(c.polAt) < c.ttl, c.gen
	c.mu.Unlock()
	if fresh && (!force || gen != sawGen) {
		return p, gen, nil
	}
	select {
	case c.fetch <- struct{}{}:
		defer func() { <-c.fetch }()
	case <-ctx.Done():
		return Policy{}, 0, ctx.Err()
	}
	c.mu.Lock()
	p, fresh, gen = c.pol, c.pol.Algorithms != nil && c.now().Sub(c.polAt) < c.ttl, c.gen
	c.mu.Unlock()
	if fresh && (!force || gen != sawGen) { // another send read it while this one waited
		return p, gen, nil
	}
	c.mu.Lock()
	ferr, recent := c.failErr, c.failErr != nil && c.now().Sub(c.failAt) < retryVersions
	c.mu.Unlock()
	if recent {
		// sends that wait on a service that is down do not each wait for a timeout
		if !force && p.Algorithms != nil {
			return p, gen, nil
		}
		return Policy{}, gen, ferr
	}
	stale := p
	p, err := c.readVersions(ctx)
	c.mu.Lock()
	gen = c.gen
	c.mu.Unlock()
	if err != nil && !force && stale.Algorithms != nil {
		c.mu.Lock()
		c.polAt = c.now().Add(-c.ttl + retryVersions) // look again in a minute, not on every send
		c.mu.Unlock()
		return stale, gen, nil // Versions is down but LogEvents may not be: the last policy is the best there is
	}
	return p, gen, err
}

// Send posts one event and classifies the outcome. It makes at most two POSTs: after a 434 or 438 it reads Versions again, signs again with what the
// service now accepts and posts once more. ctx bounds the whole send; each request has its own timeout too.
func (c *Client) Send(ctx context.Context, e *Event) Result {
	if e == nil || e.d == nil {
		return Result{Disposition: Quarantine, Err: errors.New("i3log: no event")}
	}
	pol, gen, err := c.policy(ctx, false, 0)
	if err != nil {
		return Result{Disposition: Retry, Err: err}
	}
	res := c.attempt(ctx, e, pol)
	if res.Status != 434 && res.Status != 438 {
		return res
	}
	pol, _, err = c.policy(ctx, true, gen)
	if err != nil {
		res.Err = err
		return res
	}
	again := c.attempt(ctx, e, pol)
	again.Resigned = true
	return again
}

// attempt signs for the policy and posts once.
func (c *Client) attempt(ctx context.Context, e *Event, pol Policy) Result {
	alg, err := pol.Choose(c.signer != nil && c.now().Before(c.signer.NotAfter())) // an expired certificate is not used to sign
	if err == nil && c.require && alg != AlgEdDSA {
		err = fmt.Errorf("signing is required and the service or the key does not allow it: %w", ErrNoAlgorithm) // never an unsigned event
	}
	if err != nil {
		return Result{Disposition: Retry, Err: err}
	}
	j, err := Encode(e, alg, c.signer)
	if err != nil {
		return Result{Disposition: Quarantine, Algorithm: alg, Err: err}
	}
	a, err := c.do(ctx, http.MethodPost, "/LogEvents", j.Bytes())
	if err != nil {
		return Result{Disposition: Retry, Status: a.status, Algorithm: alg, RetryAfter: a.retryAfter, Err: err}
	}
	return classify(a, alg)
}

// classify maps the status of a POST to the sender's next step (4.12.3.1.2).
func classify(a answer, alg string) Result {
	r := Result{Status: a.status, Algorithm: alg, RetryAfter: a.retryAfter}
	switch {
	case a.status == http.StatusCreated:
		r.Disposition, r.LogEventID = Delivered, parseLogEventID(a.body)
	case a.status >= 460 && a.status <= 463:
		r.Disposition, r.Err = Quarantine, &StatusError{a.status} // bad, too big, extension not approved, extension disallowed
	default:
		// 434 and 438 (once re-signed), 454, 5xx, 408, 429, authentication failures and anything unexpected: the event stays
		r.Disposition, r.Err = Retry, &StatusError{a.status}
	}
	return r
}
