// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"slices"
	"time"
)

var (
	errTimeout     = errors.New("the server did not answer in time")
	errUnreachable = errors.New("the server cannot be reached")
)

type server struct {
	url string
	// guarded by Router.mu
	failures int
	probing  bool // a probe goroutine runs
	open     bool // the circuit breaker: no call is sent until a probe succeeds
	// timeouts holds the queries in a row that the server did not answer in its whole time: from the threshold on, calls pass it by but for one every
	// probe interval (retryAt). A probe says nothing about that: it asks something else, which a slow server may answer at once.
	timeouts []cacheKey // the different queries among them: one location that the server stalls on, asked again and again, counts once
	retryAt  time.Time
}

type answer struct {
	status int
	isLoST bool // application/lost+xml
	body   []byte
}

// post sends one document and returns the bounded answer.
func (r *Router) post(ctx context.Context, url string, body []byte) (answer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return answer{}, errUnreachable
	}
	req.Header.Set("Content-Type", contentType+";charset=utf-8")
	req.Header.Set("Accept", contentType)
	res, err := r.http.Do(req)
	if err != nil {
		return answer{}, transportError(ctx)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return answer{}, errRedirect // never followed
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxDocument+1))
	if err != nil {
		return answer{}, transportError(ctx)
	}
	if len(b) > maxDocument {
		return answer{}, errMalformed
	}
	mt, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	return answer{status: res.StatusCode, isLoST: mt == contentType, body: b}, nil
}

func transportError(ctx context.Context) error {
	if ctx.Err() != nil {
		return errTimeout
	}
	return errUnreachable
}

func (r *Router) ask(ctx context.Context, url string, query []byte) (_ response, failed error) {
	var peer string
	if r.observer != nil {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(c httptrace.GotConnInfo) { peer = c.Conn.RemoteAddr().String() }})
	}
	sent := time.Now()
	a, err := r.post(ctx, url, query)
	var out response
	defer func() { r.observe(ctx, url, query, a.body, peer, sent, failed) }()
	if err != nil {
		return response{}, err
	}
	err = errMalformed
	if a.isLoST {
		out, err = parseResponse(a.body)
	}
	// RFC 5222 sends errors with 200; some servers use the HTTP status as well
	if a.status != http.StatusOK && (err == nil || errors.Is(err, errMalformed)) {
		return response{}, errUnreachable
	}
	return out, err
}

// find asks the servers in their order until one answers. An answer about the query itself is final.
func (r *Router) find(ctx context.Context, key cacheKey, query []byte) (response, error) {
	last := errUnreachable // every breaker open
	for _, s := range r.servers {
		if ctx.Err() != nil {
			return response{}, errTimeout
		}
		if r.skip(s) {
			continue
		}
		start := time.Now()
		attempt, cancel := context.WithTimeout(ctx, r.serverTimeout)
		out, err := r.ask(attempt, s.url, query)
		cancel()
		switch {
		case err == nil, errors.Is(err, errRejected):
			r.succeeded(s)
			return out, err
		case errors.Is(err, errRedirect):
		case errors.Is(err, errTimeout) && time.Since(start) < r.serverTimeout:
			// the budget or the caller ended the attempt before the server had its whole time
		case errors.Is(err, errTimeout):
			r.timedOut(s, key)
			r.failed(s)
		default:
			r.failed(s)
		}
		last = err
	}
	return response{}, last
}

// skip says whether a call passes the server by. A slow server is let one call through when its pause is over, and the pause starts again with it.
func (r *Router) skip(s *server) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.open {
		return true
	}
	if len(s.timeouts) < r.breakerFailures {
		return false
	}
	now := r.now()
	if now.Before(s.retryAt) {
		return true
	}
	s.retryAt = now.Add(r.probeInterval)
	return false
}

func (r *Router) timedOut(s *server, key cacheKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(s.timeouts) >= r.breakerFailures || slices.Contains(s.timeouts, key) {
		return
	}
	if s.timeouts = append(s.timeouts, key); len(s.timeouts) >= r.breakerFailures {
		s.retryAt = r.now().Add(r.probeInterval)
	}
}

func (r *Router) succeeded(s *server) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s.failures, s.open, s.timeouts = 0, false, nil
}

// failed counts a failure. Enough of them in a row start a probe, and only a failed probe opens the breaker: a caller chooses what is
// asked, so failing queries alone must not take a server away from the other callers.
func (r *Router) failed(s *server) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s.failures++
	if s.failures < r.breakerFailures || s.probing || r.life.Err() != nil {
		return
	}
	s.probing = true
	r.background.Go(func() { r.probe(r.life, s) })
}

// probeBody asks for the list of services: it carries no location.
var probeBody = []byte(`<?xml version="1.0" encoding="UTF-8"?><listServices xmlns="` + nsLoST + `"><service>urn:service:sos</service></listServices>`)

// probe asks a server that keeps failing: at once, then on every interval while its breaker is open.
func (r *Router) probe(ctx context.Context, s *server) {
	t := time.NewTicker(r.probeInterval)
	defer t.Stop()
	for !r.probed(s, r.alive(ctx, s.url)) {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// probed applies a probe's result and says whether the probing is over.
func (r *Router) probed(s *server, alive bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case alive:
		s.failures, s.open = 0, false
	case s.failures >= r.breakerFailures: // else a query succeeded meanwhile
		s.open = true
		return false
	}
	s.probing = false
	return true
}

func (r *Router) alive(ctx context.Context, url string) bool {
	ctx, cancel := context.WithTimeout(ctx, r.serverTimeout)
	defer cancel()
	a, err := r.post(ctx, url, probeBody)
	if err != nil || !a.isLoST {
		return false
	}
	root, err := parseXML(a.body)
	if err != nil || root.name.Space != nsLoST {
		return false
	}
	switch root.name.Local {
	case "listServicesResponse", "redirect":
		return true
	case "errors":
		return errors.Is(errorKind(root), errRejected)
	}
	return false
}
