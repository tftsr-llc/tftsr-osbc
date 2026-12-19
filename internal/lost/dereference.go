// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// errBadReference: the location server answered with something that is not a usable PIDF-LO.
var errBadReference = errors.New("the location server's answer is not a location")

const pidfType = "application/pidf+xml"

// derefKey is the one form a host:port is compared in: an address as netip writes it (so that two spellings of one address are one), a name in lower case.
func derefKey(host, port string) string {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if a, err := netip.ParseAddr(host); err == nil && a.Zone() == "" {
		host = a.Unmap().String()
	} else {
		host = strings.ToLower(host)
	}
	return net.JoinHostPort(host, port)
}

// derefTable turns the configured hosts into the set a reference is compared with: host:port in lower case, the port given.
func derefTable(hosts []string) (map[string]bool, error) {
	out := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		host, port, err := net.SplitHostPort(h)
		n, perr := strconv.Atoi(port)
		if err != nil || host == "" || perr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port ||
			strings.ContainsFunc(host, func(r rune) bool { return r <= ' ' || r >= 0x7f || strings.ContainsRune("*/@?#%\\", r) }) {
			return nil, fmt.Errorf("lost: a dereference host is host:port with a plain host and a port, not %q", h)
		}
		out[derefKey(host, port)] = true
	}
	return out, nil
}

// derefTarget returns the first reference that may be fetched: https, no credentials or fragment, and a host and port that are on the list.
func (r *Router) derefTarget(refs References) (string, bool) {
	if len(r.derefHosts) == 0 {
		return "", false
	}
	for _, ref := range refs {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.Hostname() == "" || u.Port() == "" {
			continue
		}
		if r.derefHosts[derefKey(u.Hostname(), u.Port())] {
			return u.String(), true
		}
	}
	return "", false
}

// locFlight is one fetch under way, shared by the calls that name the same reference.
type locFlight struct {
	done chan struct{} // closed when loc and err are set
	loc  Location
	err  error
}

// fetchLocation gets the PIDF-LO a reference names. Calls with the same reference share one fetch, and fetches have places of their own, so that a slow
// location server cannot take the places of the queries of calls that carry their location. A caller waits no longer than its own context.
func (r *Router) fetchLocation(ctx context.Context, ref string) (Location, error) {
	r.mu.Lock()
	f, joined := r.fetches[ref]
	if !joined {
		select {
		case r.fetching <- struct{}{}:
			f = &locFlight{done: make(chan struct{})}
			r.fetches[ref] = f
			r.background.Go(func() { r.fetch(ref, f) }) //nolint:contextcheck // shared by the calls that name the reference: it has its own time and ends at Close
		default:
			r.mu.Unlock()
			return Location{}, errOverload
		}
	}
	r.mu.Unlock()
	select {
	case <-f.done:
		return f.loc, f.err
	case <-ctx.Done():
		return Location{}, errTimeout
	}
}

// fetch runs one fetch. It has its own time, at most half of the total: the query that follows needs the rest.
func (r *Router) fetch(ref string, f *locFlight) {
	ctx, cancel := context.WithTimeout(r.life, min(r.serverTimeout, r.totalTimeout/2))
	defer cancel()
	defer func() {
		if recover() != nil { // the value is dropped: it could quote the location
			f.loc, f.err = Location{}, errBadReference
		}
		r.mu.Lock()
		delete(r.fetches, ref)
		r.mu.Unlock()
		<-r.fetching
		close(f.done)
	}()
	f.loc, f.err = r.get(ctx, ref)
}

// get is the HTTPS GET (RFC 6753). The address is checked as for an ECRF, no redirect is followed and the answer is bounded; what it says goes through
// the same parser as a location in the request.
func (r *Router) get(ctx context.Context, ref string) (Location, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ref, http.NoBody)
	if err != nil {
		return Location{}, errUnreachable
	}
	req.Header.Set("Accept", pidfType)
	res, err := r.locHTTP.Do(req)
	if err != nil {
		return Location{}, transportError(ctx)
	}
	defer func() { _ = res.Body.Close() }()
	switch {
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return Location{}, errRedirect // never followed
	case res.StatusCode != http.StatusOK:
		return Location{}, errUnreachable
	}
	if mt, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type")); mt != pidfType {
		return Location{}, errBadReference
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return Location{}, transportError(ctx)
	}
	if len(b) > maxBody {
		return Location{}, errBadReference
	}
	loc, err := ParsePIDFLO(b)
	if err != nil {
		return Location{}, errBadReference
	}
	return loc, nil
}
