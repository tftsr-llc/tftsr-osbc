// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net/netip"
	"regexp"
	"slices"
)

// SNMP lets a monitoring system read the state of the SBC over SNMPv3 (docs/MONITORING.md, "SNMPv3 polling"). The section being present switches the agent on. It is read
// only, answers on the management link alone and only the sources it lists, and has no other version of SNMP than 3 with authentication and encryption.
type SNMP struct {
	// Port is the UDP port of the agent (default 161).
	Port int `json:"port,omitempty"`
	// AllowedSources are the monitoring systems that may ask, as addresses or CIDRs. There is no default and no way to say "everybody".
	AllowedSources []string `json:"allowed_sources"`
	// Users are the SNMPv3 users. Each may read everything the agent has, and change nothing.
	Users []SNMPUser `json:"users"`
	// SharedAddress has the active node of a pair answer on the shared management address (ha.management_vip) too, with its own engine ID.
	SharedAddress bool `json:"shared_address,omitempty"`
	// Contact and Location are sysContact and sysLocation.
	Contact  string `json:"contact,omitempty"`
	Location string `json:"location,omitempty"`
}

// SNMPUser is a user of the agent. The passwords are in files (area "snmp" of the uploaded files), never in the configuration.
type SNMPUser struct {
	Name string `json:"name"`
	// Auth is sha256 (the default), sha384 or sha512. The encryption is always AES-128.
	Auth             string `json:"auth,omitempty"`
	AuthPasswordFile string `json:"auth_password_file"`
	PrivPasswordFile string `json:"priv_password_file"`
}

// SNMP defaults and bounds.
const (
	DefaultSNMPPort = 161
	DefaultSNMPAuth = "sha256"
	MaxSNMPUsers    = 8
	MaxSNMPText     = 128
	// SNMPKeyDir is where the password files are: a directory of its own, root's, so that no other feature can serve them.
	SNMPKeyDir = "/etc/osbc-snmp-keys/"
	// SNMPDir is the folder of the agent's own configuration, which holds the passwords for the agent's group.
	SNMPDir = "/etc/osbc-snmp"
)

var (
	snmpAuths  = []string{"sha256", "sha384", "sha512"}
	snmpNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,31}$`) // the user name of RFC 3414 has at most 32 octets
	snmpTextRe = regexp.MustCompile(`^[ -~]*$`)                           // a DisplayString
	snmpKeyRe  = regexp.MustCompile(`^/etc/osbc-snmp-keys/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.secret$`)
)

// PortOrDefault is the port, applying the default.
func (s SNMP) PortOrDefault() int { return orDefault(s.Port, DefaultSNMPPort) }

// AuthOrDefault is the authentication protocol, applying the default.
func (u SNMPUser) AuthOrDefault() string { return orDefaultString(u.Auth, DefaultSNMPAuth) }

// Sources are the allowed sources as prefixes, in the order given (call it on a validated configuration).
func (s SNMP) Sources() []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s.AllowedSources {
		if p, err := parseSourcePrefix(x); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// SNMPAddresses are the addresses the agent answers on: those of the management link (own), of the families the allowed sources have, and the shared management address of
// the pair, "" when the agent does not answer on it.
func (c Config) SNMPAddresses() (own []string, shared string) {
	m := c.Management()
	if c.SNMP == nil || m == nil {
		return nil, ""
	}
	asks := func(a netip.Addr) bool {
		return slices.ContainsFunc(c.SNMP.Sources(), func(p netip.Prefix) bool { return p.Addr().Is4() == a.Is4() })
	}
	for _, s := range m.Addresses {
		if p, err := netip.ParsePrefix(s); err == nil && asks(p.Addr()) {
			own = append(own, p.Addr().String())
		}
	}
	if c.SNMP.SharedAddress && c.HA != nil {
		if p, err := netip.ParsePrefix(c.HA.ManagementVIP); err == nil && asks(p.Addr()) {
			shared = p.Addr().String()
		}
	}
	return own, shared
}

func (c Config) validateSNMP() error {
	s := c.SNMP
	if s == nil {
		return nil
	}
	m := c.Management()
	if m == nil {
		return bad("snmp: the agent answers on the management link only: give a link of the interfaces section the management role first")
	}
	if p := s.PortOrDefault(); p != DefaultSNMPPort && (p < 1024 || p > 65535 || p == HAHeartbeatPort) {
		return bad("snmp: the port must be 161, or 1024 to 65535 without %d (the heartbeats of a pair)", HAHeartbeatPort)
	}
	if len(s.AllowedSources) == 0 {
		return bad("snmp: allowed_sources is empty: list the monitoring systems that may ask")
	}
	if len(s.AllowedSources) > MaxAllowedSources {
		return bad("snmp: more than %d allowed sources", MaxAllowedSources)
	}
	seen := map[netip.Prefix]bool{}
	for _, x := range s.AllowedSources {
		p, err := parseSourcePrefix(x)
		if err != nil {
			return bad("snmp: %v", err)
		}
		if seen[p] {
			return bad("snmp: the allowed source %s is listed twice", show(x))
		}
		seen[p] = true
		if !slices.ContainsFunc(m.Addresses, func(a string) bool {
			own, err := netip.ParsePrefix(a)
			return err == nil && own.Addr().Is4() == p.Addr().Is4()
		}) {
			return bad("snmp: the allowed source %s is of an address family the management link has no address for", show(x))
		}
	}
	if len(s.Users) == 0 || len(s.Users) > MaxSNMPUsers {
		return bad("snmp: 1 to %d users are needed", MaxSNMPUsers)
	}
	names, files := map[string]bool{}, map[string]bool{}
	for _, u := range s.Users {
		switch {
		case !snmpNameRe.MatchString(u.Name):
			return bad("snmp: the user name %s must match %s", show(u.Name), snmpNameRe)
		case names[u.Name]:
			return bad("snmp: the user %q is listed twice", u.Name)
		case !slices.Contains(snmpAuths, u.AuthOrDefault()):
			return bad("snmp: user %q: auth must be sha256, sha384 or sha512", u.Name)
		}
		names[u.Name] = true
		for _, f := range []string{u.AuthPasswordFile, u.PrivPasswordFile} {
			if !snmpKeyRe.MatchString(f) {
				return bad("snmp: user %q: auth_password_file and priv_password_file must each be a .secret file directly in %s (a path, never the password)", u.Name, SNMPKeyDir)
			}
			if files[f] {
				return bad("snmp: user %q: the file %s is used twice: every password has a file of its own", u.Name, f)
			}
			files[f] = true
		}
	}
	if s.SharedAddress && (c.HA == nil || c.HA.ManagementVIP == "") {
		return bad("snmp: shared_address needs a pair with a shared management address (ha.management_vip)")
	}
	for name, v := range map[string]string{"contact": s.Contact, "location": s.Location} {
		if len(v) > MaxSNMPText || !snmpTextRe.MatchString(v) {
			return bad("snmp: %s is plain ASCII text of at most %d characters", name, MaxSNMPText)
		}
	}
	return nil
}
