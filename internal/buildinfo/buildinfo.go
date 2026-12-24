// SPDX-License-Identifier: AGPL-3.0-only

// Package buildinfo says what this build is and where its source is offered. The program is AGPL-3.0-only: section 13 obliges whoever runs a
// MODIFIED version that users interact with over a network to offer those users the corresponding source of that version. The offer is
// SourceURL, given to everybody (no login, no permission) by `GET /v1/source` and in the OpenAPI document, and shown by the status,
// `osbc-cli show version` and `osbc-api version`.
//
// An unmodified build offers the public repository. A modified build must say where ITS source is, by setting the variable at link time:
//
//	go build -ldflags "-X github.com/tftsr-llc/tftsr-osbc/internal/buildinfo.SourceURL=https://git.example.org/acme/osbc" ./cmd/...
//
// The image build does it with --build-arg OSBC_SOURCE_URL=... and proves it (packaging/sbc/Containerfile). A value that is not a valid offer
// (see CheckSource) makes the service refuse to start. What no check can catch is a misspelled symbol path: the Go linker ignores a -X it
// cannot place, the default stays, and that is valid. After building, look at the output of `osbc-api version`.
package buildinfo

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// SPDX is the license of the program.
const SPDX = "AGPL-3.0-only"

// Version is the version of this build, set at link time (-X ...buildinfo.Version=1.2.3); a build from the source tree says dev.
var Version = "dev"

// CompatiblePeer says nil when two nodes of a pair may run these releases together: the same major number, and minor numbers at most one apart (the rolling
// upgrade leaves a pair on two releases for a while, and no more than that). A release that is empty or "dev" is a development build, or a peer from before
// this check, and is taken; anything else must be three numbers.
// ErrFarRelease says that two releases are too far apart (and not that one of them is no release).
var ErrFarRelease = errors.New("buildinfo: the peer runs a release more than one release away from this one")

func CompatiblePeer(own, peer string) error {
	if own == "" || own == "dev" || peer == "" || peer == "dev" {
		return nil
	}
	a, err1 := releaseOf(own)
	b, err2 := releaseOf(peer)
	if err1 != nil || err2 != nil {
		return errors.New("buildinfo: a release is not three numbers")
	}
	if a[0] != b[0] || a[1]-b[1] > 1 || b[1]-a[1] > 1 {
		return ErrFarRelease
	}
	return nil
}

// IsRelease says whether s is the name of a release, three numbers; a development build has none.
func IsRelease(s string) bool {
	_, err := releaseOf(s)
	return err == nil
}

func releaseOf(s string) (v [3]int, err error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, errors.New("not three numbers")
	}
	for i, p := range parts {
		if p == "" || len(p) > 6 {
			return v, errors.New("not a number")
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return v, errors.New("not a number")
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return v, err
		}
		v[i] = n
	}
	return v, nil
}

// ReleaseDate is the day this build was released (YYYY-MM-DD), set at link time together with Version by the release pipeline
// (-X ...buildinfo.ReleaseDate=2026-12-01). A perpetual license covers the builds released up to its updates_until date
// (internal/license), so a release build must carry it; a build from the source tree says nothing and is not judged.
var ReleaseDate = ""

// TestRelease is "1" in the programs of a test medium (-X ...buildinfo.TestRelease=1): one that can carry the keys of development, and whose host takes another one.
var TestRelease = ""

// SourceURL is where the corresponding source of this build is offered (see the package comment). The default is the public repository of
// the module; a test keeps it equal to the module path.
var SourceURL = "https://github.com/tftsr-llc/tftsr-osbc"

// maxSourceURL bounds the offer: it is printed on terminals and shown in the status.
const maxSourceURL = 512

var (
	// urlChars is what an offer may be made of: the unreserved and sub-delimiter characters of RFC 3986, the escape, the colon and the
	// slash (and brackets for an IPv6 address). Not @ ? # (credentials, query, fragment), not quotes, angle brackets, backslash, braces,
	// bar, caret or backtick, which no real location needs and which break out of an HTML attribute or a shell line.
	urlChars = regexp.MustCompile(`^[A-Za-z0-9._~:/%!$&'()*+,;=\[\]-]+$`)
	// dnsLabel is a letters-digits-hyphen label that neither starts nor ends with a hyphen.
	dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// CheckSource says whether u can be the offer of the source: a lowercase https location whose host is a DNS name with at least two labels (not
// ending in a number, not a name that exists on one network only) or a public IP address (not private, loopback, link-local, documentation,
// translation or reserved), with a port (if any) of 1 to 65535, no credentials, query or fragment, made only of the characters of urlChars. So
// it cannot carry a secret, cannot move the cursor or forge a line where it is printed, cannot break out of a page that shows it, and
// does not name this machine or a private network (which users elsewhere could not reach). It cannot know that the location really serves
// the source: that is the builder's to check.
func CheckSource(u string) error {
	if u == "" || len(u) > maxSourceURL {
		return errors.New("the source URL is empty or too long")
	}
	if !strings.HasPrefix(u, "https://") {
		return errors.New("the source URL must be an https URL written in lower case (https://...)")
	}
	if !urlChars.MatchString(u) {
		return errors.New("the source URL has a character that a location does not need (no spaces, quotes, angle brackets, backslash, @, ? or #)")
	}
	p, err := url.Parse(u)
	if err != nil {
		return errors.New("the source URL is not a URL")
	}
	host := p.Hostname()
	if host == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" {
		return errors.New("the source URL needs a host, and has no credentials, query or fragment")
	}
	if strings.HasSuffix(p.Host, ":") {
		return errors.New("the source URL has a colon without a port")
	}
	if port := p.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return errors.New("the source URL has a port that is not 1 to 65535")
		}
	}
	return checkHost(host, strings.HasPrefix(p.Host, "["))
}

// notPublic are the address ranges that are not routable on the public internet: what no user outside one network could reach.
var notPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

var global6 = netip.MustParsePrefix("2000::/3")

// localSuffixes are names that exist on one network only (RFC 6761, RFC 6762, RFC 8375 and the usual private suffixes), as the last label.
var localSuffixes = map[string]bool{"localhost": true, "local": true, "internal": true, "localdomain": true, "invalid": true, "test": true, "example": true, "alt": true, "onion": true, "lan": true, "home": true, "corp": true}

// numericLabel is a label that is only digits or a 0x number: a host whose last label is one is an old-style IPv4 address (127.1, 0x7f.1,
// 2130706433) that resolvers and browsers turn into a real address, never a name.
var numericLabel = regexp.MustCompile(`^([0-9]+|0[xX][0-9a-fA-F]*)$`)

func checkHost(host string, bracketed bool) error {
	if a, err := netip.ParseAddr(host); err == nil || bracketed {
		if err != nil || a.Zone() != "" {
			return errors.New("the source URL has an IP address that is not valid")
		}
		a = a.Unmap()
		// the only IPv6 block handed out as public unicast is 2000::/3; everything else (the IPv4-compatible and SIIT forms of ::/96, 64:ff9b::,
		// 100::, 5f00:: and the rest) is reserved, translation or not routable
		if !a.IsGlobalUnicast() || a.Is6() && !global6.Contains(a) {
			return errors.New("the source URL names an address that is not a public unicast address")
		}
		for _, p := range notPublic {
			if p.Contains(a) {
				return errors.New("the source URL names an address that users outside one network cannot reach (private, loopback, link-local, documentation, translation or reserved range)")
			}
		}
		return nil
	}
	if len(host) > 253 {
		return errors.New("the source URL's host is too long")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return errors.New("the source URL's host must be a full DNS name such as git.example.org")
	}
	for _, l := range labels {
		if !dnsLabel.MatchString(l) {
			return errors.New("the source URL's host is not a valid DNS name")
		}
	}
	last := strings.ToLower(labels[len(labels)-1])
	switch {
	case numericLabel.MatchString(last):
		return errors.New("the source URL's host ends in a number: that is an old-style IP address, not a name")
	case localSuffixes[last] || (last == "arpa" && strings.EqualFold(labels[len(labels)-2], "home")):
		return errors.New("the source URL's host is a name that exists on one network only")
	}
	return nil
}
