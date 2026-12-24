// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"reflect"
	"strings"
	"testing"
)

// snmpConfig is a valid pair with the agent on.
func snmpConfig() Config {
	c := withHA()
	c.SNMP = &SNMP{AllowedSources: []string{"10.0.0.0/24", "198.51.100.7"}, Users: []SNMPUser{{Name: "nms", AuthPasswordFile: SNMPKeyDir + "nms-auth.secret", PrivPasswordFile: SNMPKeyDir + "nms-priv.secret"}}}
	return c
}

func TestSNMPAccepted(t *testing.T) {
	for name, mut := range map[string]func(*SNMP){
		"as it is": func(*SNMP) {}, "another port": func(s *SNMP) { s.Port = 1161 }, "sha512": func(s *SNMP) { s.Users[0].Auth = "sha512" },
		"texts": func(s *SNMP) { s.Contact, s.Location = "NOC, +1 555 0100", "Rack 4" },
	} {
		c := snmpConfig()
		mut(c.SNMP)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSNMPRefused(t *testing.T) {
	second := SNMPUser{Name: "b", AuthPasswordFile: SNMPKeyDir + "b-auth.secret", PrivPasswordFile: SNMPKeyDir + "b-priv.secret"}
	for name, x := range map[string]struct {
		mut  func(*Config)
		want string
	}{
		"no management link":        {func(c *Config) { c.Interfaces, c.HA = nil, nil }, "management link"},
		"no source":                 {func(c *Config) { c.SNMP.AllowedSources = nil }, "allowed_sources"},
		"everybody":                 {func(c *Config) { c.SNMP.AllowedSources = []string{"0.0.0.0/0"} }, "snmp"},
		"everybody in two halves":   {func(c *Config) { c.SNMP.AllowedSources = []string{"0.0.0.0/1", "128.0.0.0/1"} }, "snmp"},
		"a name as the source":      {func(c *Config) { c.SNMP.AllowedSources = []string{"nms.example.com"} }, "address or a CIDR"},
		"a source twice":            {func(c *Config) { c.SNMP.AllowedSources = []string{"10.0.0.9", "10.0.0.9/32"} }, "twice"},
		"a family that is not here": {func(c *Config) { c.SNMP.AllowedSources = []string{"2001:db8::1"} }, "family"},
		"a low port":                {func(c *Config) { c.SNMP.Port = 443 }, "port"},
		"the port of the pair":      {func(c *Config) { c.SNMP.Port = HAHeartbeatPort }, "port"},
		"no user":                   {func(c *Config) { c.SNMP.Users = nil }, "users"},
		"a user twice":              {func(c *Config) { u := second; u.Name = "nms"; c.SNMP.Users = append(c.SNMP.Users, u) }, "twice"},
		"a name with a quote":       {func(c *Config) { c.SNMP.Users[0].Name = `a"b` }, "name"},
		"sha1":                      {func(c *Config) { c.SNMP.Users[0].Auth = "sha1" }, "sha256"},
		"md5":                       {func(c *Config) { c.SNMP.Users[0].Auth = "md5" }, "sha256"},
		"no privacy":                {func(c *Config) { c.SNMP.Users[0].PrivPasswordFile = "" }, "priv_password_file"},
		"a password":                {func(c *Config) { c.SNMP.Users[0].AuthPasswordFile = "correct horse battery" }, "never the password"},
		"a file elsewhere":          {func(c *Config) { c.SNMP.Users[0].AuthPasswordFile = "/etc/osbc-ha/pair.secret" }, "directly in"},
		"a file above":              {func(c *Config) { c.SNMP.Users[0].AuthPasswordFile = SNMPKeyDir + "../shadow.secret" }, "directly in"},
		"one file for both":         {func(c *Config) { c.SNMP.Users[0].PrivPasswordFile = c.SNMP.Users[0].AuthPasswordFile }, "twice"},
		"a file of two users": {func(c *Config) {
			u := second
			u.AuthPasswordFile = c.SNMP.Users[0].AuthPasswordFile
			c.SNMP.Users = append(c.SNMP.Users, u)
		}, "twice"},
		"shared without an address": {func(c *Config) { c.SNMP.SharedAddress = true; c.HA.ManagementVIP = "" }, "management_vip"},
		"a contact of two lines":    {func(c *Config) { c.SNMP.Contact = "a\nb" }, "contact"},
		"a long location":           {func(c *Config) { c.SNMP.Location = strings.Repeat("x", MaxSNMPText+1) }, "location"},
	} {
		c := snmpConfig()
		x.mut(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v, want it to say %q", name, err, x.want)
		} else if strings.Contains(err.Error(), "horse") {
			t.Errorf("%s: the error repeats what may be a password: %v", name, err)
		}
	}
}

// The agent answers on the node's own management addresses, of the families it is asked from, and on the shared one only when that is configured.
func TestTheAddressesOfTheAgent(t *testing.T) {
	c := snmpConfig()
	c.HA.ManagementVIP = "10.0.0.20/24"
	m := c.Management()
	want := strings.Split(m.Addresses[0], "/")[0]
	m.Addresses = append(m.Addresses, "2001:db8:5::5/64")
	if own, shared := c.SNMPAddresses(); !reflect.DeepEqual(own, []string{want}) || shared != "" {
		t.Errorf("%v %q", own, shared)
	}
	c.SNMP.SharedAddress = true
	if _, shared := c.SNMPAddresses(); shared != "10.0.0.20" {
		t.Errorf("shared %q", shared)
	}
}

// The section is the pair's: both nodes answer the same systems and users.
func TestTheSNMPSectionIsShared(t *testing.T) {
	c := snmpConfig()
	s, l, err := Split(c)
	if err != nil || !reflect.DeepEqual(s.SNMP, c.SNMP) {
		t.Fatalf("%v %+v", err, s.SNMP)
	}
	if back, err := Join(s, l); err != nil || !reflect.DeepEqual(back.SNMP, c.SNMP) {
		t.Fatalf("%v %+v", err, back.SNMP)
	}
}
