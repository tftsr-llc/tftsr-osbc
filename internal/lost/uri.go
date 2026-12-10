// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	errURI = errors.New("not a sip, sips or tel URI this SBC can compare")

	userRe    = regexp.MustCompile(`^([A-Za-z0-9._!~*'()&=+$,;?/:#-]|%[0-9A-Fa-f]{2})+$`)
	hostRe    = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*$`)
	paramRe   = regexp.MustCompile(`^([a-z0-9._!~*'()\[\]/:&+$-]|%[0-9a-f]{2})+(=([a-z0-9._!~*'()\[\]/:&+$-]|%[0-9a-f]{2})+)?$`)
	telRe     = regexp.MustCompile(`^\+?[0-9a-f*#.()-]+$`)
	escapedRe = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
)

// NormalizeURI returns the form in which a trunk's lost_uris and a mapping's URI are compared. Only some of what RFC 3261 section 19.1.4
// calls the same is made the same: the case of the scheme, host and parameters, the order of the parameters, a final dot of the host and
// the spelling of an IPv6 address and of percent escapes. The user part keeps its case and escapes, a port written is not the same as one
// left out, and a URI with headers is refused.
func NormalizeURI(s string) (string, error) {
	if len(s) > maxURILen || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
		return "", errURI
	}
	scheme, rest, ok := strings.Cut(s, ":")
	scheme = strings.ToLower(scheme)
	if !ok || rest == "" {
		return "", errURI
	}
	if scheme == "tel" {
		number, params, err := splitParams(rest)
		if number = strings.ToLower(number); err != nil || !telRe.MatchString(number) {
			return "", errURI
		}
		return "tel:" + number + params, nil
	}
	if scheme != "sip" && scheme != "sips" {
		return "", errURI
	}
	out := scheme + ":"
	if user, after, found := strings.Cut(rest, "@"); found {
		if !userRe.MatchString(user) {
			return "", errURI
		}
		out, rest = out+upperEscapes(user)+"@", after
	}
	hostport, params, err := splitParams(rest)
	if err != nil {
		return "", errURI
	}
	host, port, err := splitHost(hostport)
	if err != nil {
		return "", errURI
	}
	out += host + port + params
	if len(out) > maxURILen {
		return "", errURI
	}
	return out, nil
}

func upperEscapes(s string) string { return escapedRe.ReplaceAllStringFunc(s, strings.ToUpper) }

// splitParams lowers, checks and sorts the ;parameters.
func splitParams(s string) (head, params string, err error) {
	f := strings.Split(s, ";")
	seen := map[string]bool{}
	for i := 1; i < len(f); i++ {
		f[i] = strings.ToLower(f[i])
		name, _, _ := strings.Cut(f[i], "=")
		if !paramRe.MatchString(f[i]) || seen[name] {
			return "", "", errURI
		}
		seen[name] = true
		f[i] = upperEscapes(f[i])
	}
	slices.Sort(f[1:])
	for _, p := range f[1:] {
		params += ";" + p
	}
	return f[0], params, nil
}

// splitHost checks host[:port]; port comes back with its colon.
func splitHost(s string) (host, port string, err error) {
	var written bool
	if v6, after, found := strings.Cut(s, "]"); found {
		a, perr := netip.ParseAddr(strings.TrimPrefix(v6, "["))
		if perr != nil || !strings.HasPrefix(v6, "[") || !a.Is6() || a.Zone() != "" || (after != "" && after[0] != ':') {
			return "", "", errURI
		}
		host = "[" + a.String() + "]"
		port, written = strings.CutPrefix(after, ":")
	} else {
		host, port, written = strings.Cut(s, ":")
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if !hostRe.MatchString(host) {
			return "", "", errURI
		}
	}
	if !written {
		return host, "", nil
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", "", errURI
	}
	return host, ":" + strconv.FormatUint(n, 10), nil
}
