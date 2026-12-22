// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Monitoring is what the management interface knows of the monitoring the operator runs beside the SBC. The section is optional and changes nothing the
// signalling or the media does: it only tells the interface where a Grafana is, so that the Metrics page can show the prebuilt dashboards in it, and whether its charts show example history.
type Monitoring struct {
	// GrafanaURL is the base address of the Grafana that shows the dashboards: https, or http only to this host (localhost, 127.0.0.1, ::1), a host, an
	// optional port and an optional plain path (a Grafana served under a prefix). No credentials, query or fragment. The management interface lets its page
	// frame this one origin and no other (the page's Content-Security-Policy is built from it), so it is checked as strictly as an address that goes into a
	// header.
	GrafanaURL string `json:"grafana_url,omitempty"`
	// DemoHistory fills the history of the Metrics page's charts with generic example numbers (a day of them), so that the dashboards can be seen with data on a
	// service that has just started. Off by default. The numbers are not measured: the page says so and marks where they end. They live only in the history of
	// the charts (never in the exports, the alarms or the counters), and turning this off takes them out again at the next sample.
	DemoHistory bool `json:"demo_history,omitempty"`
}

// MaxGrafanaURL is the longest address the section takes.
const MaxGrafanaURL = 255

// grafanaChars is every character an address of the section may have. Whatever else a URL can carry (a percent escape, a query, a fragment, credentials, a
// space, a quote, a semicolon, a star) is not here, so none of it can reach a header.
var grafanaChars = regexp.MustCompile(`^[A-Za-z0-9.:/\[\]_~-]+$`)

var grafanaSegment = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

// ParseGrafanaURL checks an address of the section and gives its two forms: base (what the dashboards' addresses are made from, with the path and without a
// trailing slash) and origin (scheme, host and port only: what a Content-Security-Policy source names). It accepts https, and http only for a loopback host.
func ParseGrafanaURL(raw string) (base, origin string, err error) {
	fail := func(why string) (string, string, error) {
		return "", "", bad("monitoring grafana_url %s", why)
	}
	if raw == "" {
		return fail("is empty")
	}
	if len(raw) > MaxGrafanaURL || !grafanaChars.MatchString(raw) {
		return fail("must be a plain address of at most 255 characters: letters, digits and . : / [ ] _ ~ - only, with no credentials, query, fragment or escapes")
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || (scheme != "https" && scheme != "http") {
		return fail("must start with https:// (or http:// for localhost)")
	}
	authority, path, _ := strings.Cut(rest, "/")
	if path != "" {
		path = "/" + path
	}
	host, port := authority, ""
	switch {
	case strings.HasPrefix(authority, "["):
		end := strings.Index(authority, "]")
		if end < 0 {
			return fail("has an IPv6 address without its closing bracket")
		}
		host = authority[1:end]
		if after := authority[end+1:]; after != "" {
			if !strings.HasPrefix(after, ":") {
				return fail("has something after the IPv6 address that is not a port")
			}
			port = after[1:]
			if port == "" {
				return fail("has a colon and no port")
			}
		}
		ip := net.ParseIP(host)
		if ip == nil || !strings.Contains(host, ":") || !usableIP(host, true) {
			return fail("has an IPv6 address that cannot be used")
		}
		host = ip.String()
	case strings.Count(authority, ":") == 1:
		host, port, _ = strings.Cut(authority, ":")
		if port == "" {
			return fail("has a colon and no port")
		}
	case strings.Contains(authority, ":"):
		return fail("has an IPv6 address without brackets")
	}
	if strings.ContainsAny(host, "[]") {
		return fail("has brackets in a name")
	}
	if net.ParseIP(host) == nil {
		host = strings.ToLower(host)
	}
	if !validHost(host, true) {
		return fail("does not name a host the SBC can use")
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	if port != "" {
		n, perr := strconv.Atoi(port)
		if perr != nil || !allDigits(port) || port[0] == '0' || len(port) > 5 || !validPort(n) {
			return fail("has a port that is not 1 to 65535")
		}
	}
	if scheme == "http" && !loopbackName(host) {
		return fail("must be https, except for localhost, 127.0.0.1 and ::1")
	}
	if path == "/" {
		path = ""
	}
	if path != "" {
		path = strings.TrimSuffix(path, "/")
		for _, seg := range strings.Split(path[1:], "/") {
			if seg == "." || seg == ".." || !grafanaSegment.MatchString(seg) {
				return fail("has a path that is not plain names separated by single slashes")
			}
		}
	}
	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort += ":" + port
	}
	origin = scheme + "://" + hostPort
	return origin + path, origin, nil
}

func loopbackName(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// GrafanaBase is the address of the Grafana as the dashboards' links are made from it, or "" when there is none (it may be called on a nil section). It is the
// configured address in its canonical form; an address that does not pass the check gives "".
func (m *Monitoring) GrafanaBase() string {
	if m == nil || m.GrafanaURL == "" {
		return ""
	}
	base, _, err := ParseGrafanaURL(m.GrafanaURL)
	if err != nil {
		return ""
	}
	return base
}

// GrafanaOrigin is the scheme, host and port of the Grafana: the one origin the interface lets its page frame. "" when there is none.
func (m *Monitoring) GrafanaOrigin() string {
	if m == nil || m.GrafanaURL == "" {
		return ""
	}
	_, origin, err := ParseGrafanaURL(m.GrafanaURL)
	if err != nil {
		return ""
	}
	return origin
}

// DemoHistoryOn says whether the section asks for the demo history (it may be called on a nil section).
func (m *Monitoring) DemoHistoryOn() bool { return m != nil && m.DemoHistory }

func (m *Monitoring) validate() error {
	if m == nil || m.GrafanaURL == "" {
		return nil
	}
	_, _, err := ParseGrafanaURL(m.GrafanaURL)
	return err
}
