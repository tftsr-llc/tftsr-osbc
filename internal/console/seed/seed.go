// SPDX-License-Identifier: AGPL-3.0-only

// Package seed reads the drive that a hypervisor gives a new virtual machine (NoCloud, the label cidata), and takes four things from it: the host name, the address, the name
// servers and the SSH keys of osbcadmin. Everything else on it is not looked at. The program cloud-init, which other images use for this, runs any command and adds any user
// that the drive names, as root.
package seed

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// MaxFile is the largest file that is read.
const MaxFile = 64 << 10

const maxLines, maxDepth = 2000, 12

// Link is one network port with its addresses.
type Link struct {
	Name, MAC         string
	Addresses         []string // with the length of the prefix
	Gateway, Gateway6 string
	DHCP              bool
}

// Seed is what is taken from the drive.
type Seed struct {
	ID       string
	Hostname string
	Keys     []string // lines as they are on the drive: the caller parses them
	Links    []Link
	DNS      []string
	Ignored  []string // the names of settings that ask for more than is given, for the journal
}

var (
	idRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	nameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]{0,14}$`)
	macRe  = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	keyRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,40}$`)
)

// Read makes a Seed of the three files; user and network may be empty.
func Read(meta, user, network string) (Seed, error) {
	m, err := parse(meta)
	if err != nil {
		return Seed{}, fmt.Errorf("meta-data: %w", err)
	}
	s := Seed{ID: text(m, "instance-id")}
	if !idRe.MatchString(s.ID) {
		return Seed{}, errors.New("meta-data: there is no instance-id")
	}
	u := map[string]any{}
	if strings.TrimSpace(user) != "" {
		if first, _, _ := strings.Cut(user, "\n"); strings.TrimSpace(first) != "#cloud-config" {
			return Seed{}, errors.New("user-data: only #cloud-config is read, no script")
		}
		if u, err = parse(user); err != nil {
			return Seed{}, fmt.Errorf("user-data: %w", err)
		}
	}
	for _, h := range []string{text(u, "hostname"), text(u, "fqdn"), text(m, "local-hostname")} {
		if h, _, _ = strings.Cut(strings.ToLower(h), "."); s.Hostname == "" && hostRe.MatchString(h) {
			s.Hostname = h
		}
	}
	s.Keys = append(list(u, "ssh_authorized_keys"), list(m, "public-keys")...)
	for k := range u {
		switch k {
		case "hostname", "fqdn", "manage_etc_hosts", "ssh_authorized_keys", "chpasswd", "package_upgrade", "users", "user":
		default:
			if keyRe.MatchString(k) {
				s.Ignored = append(s.Ignored, k)
			}
		}
	}
	if strings.TrimSpace(network) == "" {
		return s, nil
	}
	n, err := parse(network)
	if err != nil {
		return Seed{}, fmt.Errorf("network-config: %w", err)
	}
	return s, s.network(n)
}

func text(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func list(m map[string]any, k string) []string {
	var out []string
	switch v := m[k].(type) {
	case string:
		if v != "" {
			out = append(out, v)
		}
	case []any:
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func (s *Seed) network(n map[string]any) error {
	if text(n, "version") != "1" {
		return errors.New("network-config: only version 1 is read")
	}
	items, _ := n["config"].([]any)
	for _, i := range items {
		m, ok := i.(map[string]any)
		if !ok {
			return errors.New("network-config: an entry cannot be read")
		}
		switch text(m, "type") {
		case "physical":
			l := Link{Name: text(m, "name"), MAC: strings.ToLower(text(m, "mac_address"))}
			if !nameRe.MatchString(l.Name) || (l.MAC != "" && !macRe.MatchString(l.MAC)) {
				return errors.New("network-config: a port has no valid name or MAC address")
			}
			subnets, _ := m["subnets"].([]any)
			for _, e := range subnets {
				if err := l.subnet(e); err != nil {
					return err
				}
			}
			s.Links = append(s.Links, l)
		case "nameserver":
			for _, a := range list(m, "address") {
				ip, err := netip.ParseAddr(a)
				if err != nil || ip.Zone() != "" {
					return errors.New("network-config: a name server is no address")
				}
				if len(s.DNS) < 3 {
					s.DNS = append(s.DNS, ip.String())
				}
			}
		default:
			return errors.New("network-config: only physical ports and name servers are read")
		}
	}
	return nil
}

func (l *Link) subnet(e any) error {
	m, ok := e.(map[string]any)
	if !ok {
		return errors.New("network-config: a subnet cannot be read")
	}
	switch text(m, "type") {
	case "dhcp", "dhcp4":
		l.DHCP = true
		return nil
	case "static", "static6":
	default:
		return nil // the automatic addresses of IPv6: the SBC has those that are set
	}
	a := text(m, "address")
	if !strings.Contains(a, "/") {
		a += "/" + mask(text(m, "netmask"))
	}
	p, err := netip.ParsePrefix(a)
	if err != nil {
		return errors.New("network-config: an address is not valid")
	}
	l.Addresses = append(l.Addresses, p.String())
	g := text(m, "gateway")
	if g == "" {
		return nil
	}
	ip, err := netip.ParseAddr(g)
	if err != nil || ip.Zone() != "" || ip.Is4() != p.Addr().Is4() {
		return errors.New("network-config: a gateway is not valid")
	}
	if ip.Is4() {
		l.Gateway = ip.String()
	} else {
		l.Gateway6 = ip.String()
	}
	return nil
}

// mask gives the length of the prefix of a netmask, or the text itself.
func mask(s string) string {
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() {
		return s
	}
	n, open := 0, true
	for _, b := range ip.As4() {
		for i := 7; i >= 0; i-- {
			on := b>>i&1 == 1
			if on && !open {
				return "" // a hole
			}
			open = on
			if on {
				n++
			}
		}
	}
	return strconv.Itoa(n)
}

// ---- the files ----------------------------------------------------------------------------------

type line struct {
	indent int
	text   string
}

var errForm = errors.New("the file is not in the simple form that is read")

// parse reads the small part of YAML that hypervisors write: maps and lists by their indentation, and plain or quoted values on one line. Anything else is refused.
func parse(s string) (map[string]any, error) {
	if len(s) > MaxFile {
		return nil, errors.New("the file is too large")
	}
	var ls []line
	for l := range strings.SplitSeq(s, "\n") {
		l = strings.TrimRight(l, " \r")
		t := strings.TrimLeft(l, " ")
		if t == "" || t[0] == '#' || t == "---" {
			continue
		}
		for _, r := range t {
			if r < ' ' || r == 0x7f || r == 0xfffd {
				return nil, errForm
			}
		}
		if ls = append(ls, line{len(l) - len(t), t}); len(ls) > maxLines {
			return nil, errors.New("the file has too many lines")
		}
	}
	if len(ls) == 0 {
		return map[string]any{}, nil
	}
	v, rest, err := block(ls, 0)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok || len(rest) != 0 {
		return nil, errForm
	}
	return m, nil
}

func isItem(t string) bool { return t == "-" || strings.HasPrefix(t, "- ") }

// block reads the lines that have the indentation of the first one.
func block(ls []line, depth int) (any, []line, error) {
	if depth > maxDepth {
		return nil, nil, errors.New("the file is nested too deeply")
	}
	in := ls[0].indent
	if isItem(ls[0].text) {
		var out []any
		for len(ls) > 0 && ls[0].indent == in && isItem(ls[0].text) {
			t := strings.TrimLeft(strings.TrimPrefix(ls[0].text, "-"), " ")
			inner := in + len(ls[0].text) - len(t)
			var v any
			var err error
			switch {
			case t == "" && len(ls) > 1 && ls[1].indent > in:
				v, ls, err = block(ls[1:], depth+1)
			case t == "":
				v, ls = "", ls[1:]
			case isMap(t):
				v, ls, err = block(append([]line{{inner, t}}, ls[1:]...), depth+1)
			default:
				v, err = scalar(t)
				ls = ls[1:]
			}
			if err != nil {
				return nil, nil, err
			}
			out = append(out, v)
		}
		if len(ls) > 0 && ls[0].indent > in {
			return nil, nil, errForm
		}
		return out, ls, nil
	}
	out := map[string]any{}
	for len(ls) > 0 && ls[0].indent == in && !isItem(ls[0].text) {
		k, t, ok := strings.Cut(ls[0].text, ":")
		if !ok || !isMap(ls[0].text) || !keyRe.MatchString(k) {
			return nil, nil, errForm
		}
		if _, twice := out[k]; twice {
			return nil, nil, errForm
		}
		t = strings.TrimSpace(t)
		ls = ls[1:]
		var v any
		var err error
		switch {
		case t != "":
			v, err = scalar(t)
		case len(ls) > 0 && (ls[0].indent > in || (ls[0].indent == in && isItem(ls[0].text))):
			v, ls, err = block(ls, depth+1)
		default:
			v = ""
		}
		if err != nil {
			return nil, nil, err
		}
		out[k] = v
	}
	if len(ls) > 0 && ls[0].indent > in {
		return nil, nil, errForm
	}
	return out, ls, nil
}

var mapRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,40}:( |$)`)

func isMap(t string) bool { return mapRe.MatchString(t) }

func scalar(t string) (string, error) {
	switch t[0] {
	case '\'', '"':
		if len(t) < 2 || t[len(t)-1] != t[0] || strings.ContainsAny(t[1:len(t)-1], `\`+t[:1]) {
			return "", errForm
		}
		return t[1 : len(t)-1], nil
	case '|', '>', '&', '*', '!', '{', '[', '%', '@', '`':
		return "", errForm
	}
	if i := strings.Index(t, " #"); i >= 0 {
		t = strings.TrimRight(t[:i], " ")
	}
	return t, nil
}
