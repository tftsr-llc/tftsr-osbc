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
	"net/url"
	"strconv"
	"strings"
)

// errBadReference: the location server answered with something that is not a usable PIDF-LO.
var errBadReference = errors.New("the location server's answer is not a location")

const pidfType = "application/pidf+xml"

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
		out[net.JoinHostPort(strings.ToLower(host), port)] = true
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
		if r.derefHosts[net.JoinHostPort(strings.ToLower(u.Hostname()), u.Port())] {
			return u.String(), true
		}
	}
	return "", false
}

// fetchLocation gets the PIDF-LO a reference names (RFC 6753: HTTPS GET). The address is checked as for an ECRF, no redirect is followed and the
// answer is bounded; what it says goes through the same parser as a location in the request. One fetch counts as one query in flight.
func (r *Router) fetchLocation(ctx context.Context, ref string) (Location, error) {
	select {
	case r.inFlight <- struct{}{}:
		defer func() { <-r.inFlight }()
	default:
		return Location{}, errOverload
	}
	ctx, cancel := context.WithTimeout(ctx, r.serverTimeout)
	defer cancel()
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
