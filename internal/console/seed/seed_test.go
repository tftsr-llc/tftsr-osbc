// SPDX-License-Identifier: AGPL-3.0-only

package seed

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	meta = "instance-id: 3f0c5e0a7d\n"
	user = `#cloud-config
hostname: SBC-1
manage_etc_hosts: true
fqdn: sbc-1.example.com
user: osbcadmin
password: $5$abc$def
ssh_authorized_keys:
  - ssh-ed25519 AAAA me@home
  - 'ssh-rsa BBBB'
chpasswd:
  expire: False
users:
  - default
package_upgrade: true
`
	network = `version: 1
config:
    - type: physical
      name: eth0
      mac_address: 'BC:24:11:00:00:01'
      subnets:
      - type: static
        address: '10.0.0.5'
        netmask: '255.255.255.0'
        gateway: '10.0.0.1'
      - type: static6
        address: '2001:db8::5/64'
        gateway: '2001:db8::1'
    - type: physical
      name: eth1
      subnets:
      - type: dhcp4
    - type: nameserver
      address:
      - '10.0.0.2'
      search:
      - 'example.com'
`
)

func TestTheDriveOfAHypervisor(t *testing.T) {
	s, err := Read(meta, user, network)
	if err != nil {
		t.Fatal(err)
	}
	want := Seed{ID: "3f0c5e0a7d", Hostname: "sbc-1", Keys: []string{"ssh-ed25519 AAAA me@home", "ssh-rsa BBBB"}, DNS: []string{"10.0.0.2"}, Ignored: []string{"password"}, Links: []Link{
		{Name: "eth0", MAC: "bc:24:11:00:00:01", Addresses: []string{"10.0.0.5/24", "2001:db8::5/64"}, Gateway: "10.0.0.1", Gateway6: "2001:db8::1"}, {Name: "eth1", DHCP: true}}}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("%+v", s)
	}
	if s, err := Read(meta, "", ""); err != nil || s.Hostname != "" {
		t.Fatal(err)
	}
}

func TestWhatTheDriveCannotDo(t *testing.T) {
	s, err := Read(meta, user+"runcmd:\n  - rm -rf /\nbootcmd:\n  - sh\nwrite_files:\n  - path: /etc/shadow\n    content: x\nssh_pwauth: true\n", "")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(s.Ignored)
	if want := []string{"bootcmd", "password", "runcmd", "ssh_pwauth", "write_files"}; !slices.Equal(s.Ignored, want) {
		t.Fatalf("%q", s.Ignored)
	}
	for name, f := range map[string][3]string{
		"a script":                      {meta, "#!/bin/sh\nid\n", ""},
		"no instance":                   {"", user, network},
		"an instance with a path":       {"instance-id: ../../x\n", "", ""},
		"a port by path":                {meta, "", strings.Replace(network, "name: eth0", "name: ../../x", 1)},
		"a port with a line of its own": {meta, "", strings.Replace(network, "name: eth0", "name: \"eth0\\n[x]\"", 1)},
		"an address that is a text":     {meta, "", strings.Replace(network, "10.0.0.5", "10.0.0.5;x", 1)},
		"a netmask with a hole":         {meta, "", strings.Replace(network, "255.255.255.0", "255.0.255.0", 1)},
		"a gateway of another family":   {meta, "", strings.Replace(network, "gateway: '10.0.0.1'", "gateway: '::1'", 1)},
		"version 2":                     {meta, "", "version: 2\nethernets:\n"},
		"a bridge":                      {meta, "", "version: 1\nconfig:\n- type: bridge\n"},
		"an anchor":                     {meta, "#cloud-config\nhostname: &a x\n", ""},
		"a flow map":                    {meta, "#cloud-config\nusers: {name: x}\n", ""},
		"a tab":                         {meta, "#cloud-config\n\thostname: x\n", ""},
		"a key twice":                   {meta, "#cloud-config\nhostname: x\nhostname: y\n", ""},
		"deep":                          {meta, "#cloud-config\n" + strings.Repeat("- ", 300) + "x\n", ""},
		"large":                         {meta, "#cloud-config\n" + strings.Repeat("a", MaxFile), ""},
	} {
		if _, err := Read(f[0], f[1], f[2]); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if s, err := Read(meta, "#cloud-config\nhostname: a b;id\n", ""); err != nil || s.Hostname != "" {
		t.Errorf("%q %v", s.Hostname, err)
	}
}

func FuzzRead(f *testing.F) {
	f.Add(meta, user, network)
	f.Add("instance-id: a\n", "#cloud-config\n- a:\n   -\n  - b", "version: 1\nconfig:\n -")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		s, err := Read(a, b, c)
		if err != nil {
			return
		}
		for _, l := range s.Links {
			if strings.ContainsAny(l.Name+l.Gateway+l.Gateway6+strings.Join(l.Addresses, ""), "\n;/ ") && strings.ContainsAny(l.Name, "\n;/ ") {
				t.Errorf("%+v", l)
			}
		}
	})
}
