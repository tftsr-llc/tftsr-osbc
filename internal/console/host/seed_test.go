// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
)

func TestTheFirstStartOfAVirtualMachine(t *testing.T) {
	m := newMachine(t)
	if err := os.Remove(m.path(apiConf)); err != nil {
		t.Fatal(err)
	}
	key, _ := sshKeyOf(t)
	m.plug(`{"name":"sr0","path":"/dev/sr0","type":"rom","rm":true,"fstype":"iso9660","label":"cidata"}`)
	put := func(id string) {
		m.put(t, mediumDir+"/meta-data", "instance-id: "+id+"\n")
		m.put(t, mediumDir+"/user-data", "#cloud-config\nhostname: sbc-1\nssh_authorized_keys:\n  - "+key+"\n  - 'command=\"/bin/sh\" "+key+"'\nruncmd:\n  - touch /x\n")
		m.put(t, mediumDir+"/network-config", "version: 1\nconfig:\n- type: physical\n  name: eth0\n  mac_address: 'bc:24:11:00:00:01'\n  subnets:\n  - type: static\n    address: '10.0.0.5'\n    netmask: '255.255.255.0'\n    gateway: '10.0.0.1'\n- type: nameserver\n  address:\n  - '10.0.0.2'\n")
	}
	put("one")
	nics := []installer.NIC{{Name: "ens18", MAC: "bc:24:11:00:00:01"}}
	var out bytes.Buffer
	if err := m.Seed(t.Context(), nics, &out); err != nil {
		t.Fatal(err)
	}
	conn := connections + "/first-boot-ens18.nmconnection"
	if s := m.get(t, conn); !strings.Contains(s, "interface-name=ens18\n") || !strings.Contains(s, "address1=10.0.0.5/24\nmethod=manual\ngateway=10.0.0.1\n") || !strings.Contains(s, "[ipv6]\nmethod=disabled\n") {
		t.Error(s)
	}
	if fi, err := os.Stat(m.path(conn)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Error("NetworkManager does not read a file that others can read")
	}
	if m.get(t, "/etc/hostname") != "sbc-1\n" || !strings.Contains(m.get(t, dnsConf), "servers=10.0.0.2\n") {
		t.Error("the name or the name servers")
	}
	if s := m.get(t, sshdKeys); strings.Count(s, key) != 1 || strings.Contains(s, "/bin/sh") {
		t.Error(s)
	}
	if !strings.Contains(out.String(), "runcmd") || m.exists("/x") || len(m.ran("umount")) != 1 {
		t.Error(out.String())
	}

	// the same drive again changes nothing; another one does
	m.put(t, "/etc/hostname", "mine\n")
	if err := m.Seed(t.Context(), nics, &out); err != nil || m.get(t, "/etc/hostname") != "mine\n" {
		t.Error("the change of the operator is lost:", err)
	}
	put("two")
	if err := m.Seed(t.Context(), nics, &out); err != nil || m.get(t, "/etc/hostname") != "sbc-1\n" {
		t.Error(err)
	}
	// an SBC that is set up takes nothing from a drive
	put("three")
	m.put(t, apiConf, "x")
	m.put(t, "/etc/hostname", "mine\n")
	m.procs = nil
	if err := m.Seed(t.Context(), nics, &out); err != nil || len(m.procs) != 0 || m.get(t, "/etc/hostname") != "mine\n" {
		t.Error("a drive changes an SBC in service")
	}
}

func TestADriveWithLinks(t *testing.T) {
	m := newMachine(t)
	if err := os.Remove(m.path(apiConf)); err != nil {
		t.Fatal(err)
	}
	m.plug(`{"name":"sr0","path":"/dev/sr0","type":"rom","rm":true,"fstype":"iso9660","label":"CIDATA"}`)
	if err := os.MkdirAll(m.path(mediumDir), 0o700); err != nil {
		t.Fatal(err)
	}
	m.put(t, "/root/secret", "instance-id: x\n")
	if err := os.Symlink(m.path("/root/secret"), filepath.Join(m.path(mediumDir), "meta-data")); err != nil {
		t.Fatal(err)
	}
	if err := m.Seed(t.Context(), nil, &bytes.Buffer{}); err == nil || m.exists(seedMark) {
		t.Error("a link was followed")
	}
}
