// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const (
	goodPassword = "correct horse battery"
	goodKey      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f admin@example"
)

func host() Host {
	return Host{
		Disks: []Disk{{Path: "/dev/sda", Size: 64 << 30, Model: "VIRTUAL"}, {Path: "/dev/sdb", Size: 4 << 30, Model: "SMALL"}, {Path: "/dev/sdc", Size: 200 << 30, Model: "DATA", Holds: "xfs"}},
		NICs:  []NIC{{Name: "eno1", MAC: "ac:1f:6b:00:00:01", Up: true}, {Name: "eno2", MAC: "ac:1f:6b:00:00:02", Up: true}, {Name: "eno3", MAC: "ac:1f:6b:00:00:03"}, {Name: "eno4", MAC: "ac:1f:6b:00:00:04"}},
	}
}

// answer runs the questions with the lines typed; passwords are read by the same lines, never echoed.
func answer(t *testing.T, h Host, lines ...string) (Answers, string, error) {
	t.Helper()
	var out bytes.Buffer
	c := NewConsole(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out)
	a, err := Ask(c, h)
	return a, out.String(), err
}

// single is a node with one management and one service link.
func single() []string {
	return []string{
		"sbc-east-1",                                      // host name
		"1",                                               // disk
		"1", "", "10.0.0.5/24", "10.0.0.1", "10.0.0.0/24", // management: port, no VLAN, address, gateway, who may reach it
		"2", "", "192.0.2.10/24", "192.0.2.1", // service
		"n",                                 // no more service links
		"n",                                 // not one of a pair
		"10.0.0.2, 10.0.0.3",                // name servers
		"admin", goodPassword, goodPassword, // the web administrator
		goodKey,          // SSH key
		"install", "sda", // the summary, and the name of the disk that is erased
	}
}

func TestASingleNodeGivesAConfigurationTheSBCAccepts(t *testing.T) {
	a, out, err := answer(t, host(), single()...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if a.Hostname != "sbc-east-1" || a.Disk.Path != "/dev/sda" || a.Admin != "admin" || a.Password != goodPassword || a.SSHKey != goodKey || len(a.DNS) != 2 || a.DNS[1] != "10.0.0.3" {
		t.Errorf("%+v", a)
	}
	c, err := a.Config()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	m := c.Management()
	if m == nil || m.Name != "eno1" || m.MAC != "ac:1f:6b:00:00:01" || !m.DefaultRoute || m.AllowedSources[0] != "10.0.0.0/24" {
		t.Errorf("management: %+v", m)
	}
	if c.Listen.Address != "192.0.2.10" || c.RTPEngine.MediaAddresses[0] != "192.0.2.10" || len(c.Trunks) != 0 || c.HA != nil {
		t.Errorf("%+v", c)
	}
	if strings.Contains(out, goodPassword) {
		t.Error("the password was shown")
	}
	for _, w := range []string{"sbc-east-1", "/dev/sda", "10.0.0.5/24", "192.0.2.10/24", "ERASED"} {
		if !strings.Contains(out, w) {
			t.Errorf("the summary does not say %q", w)
		}
	}
}

func TestBondsVLANsAndTheHALink(t *testing.T) {
	a, out, err := answer(t, host(),
		"sbc-1", "1",
		"1,2", "active-backup", "10", "10.0.0.5/24", "10.0.0.1", "10.0.0.0/8", // management: VLAN 10 on a bond
		"1,2", "20", "192.0.2.10/24", "192.0.2.1", // service: VLAN 20 on the same bond: its mode is known
		"y", "3", "", "198.51.100.10/24", "198.51.100.1", // a second service link
		"n",
		"y", "4", "", "172.16.0.1/30", // the HA link: no gateway is asked
		"10.0.0.2",
		"admin", goodPassword, goodPassword, goodKey, "install", "sda")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c, err := a.Config()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	by := map[string]config.Interface{}
	for _, i := range c.Interfaces {
		if _, twice := by[i.Name]; twice {
			t.Errorf("%s twice", i.Name)
		}
		by[i.Name] = i
	}
	if b := by["bond0"]; b.Kind != config.KindBond || len(b.Members) != 2 || b.BondMode != "active-backup" || b.Role != "" {
		t.Errorf("%+v", b)
	}
	if v := by["bond0.10"]; v.Role != config.RoleManagement || v.VLANID != 10 || v.Parent != "bond0" {
		t.Errorf("%+v", v)
	}
	if v := by["bond0.20"]; v.Role != config.RoleService {
		t.Errorf("%+v", v)
	}
	if v := by["eno4"]; v.Role != config.RoleHA || v.Gateway != "" {
		t.Errorf("%+v", v)
	}
	if len(c.Listen.All()) != 2 || len(c.RTPEngine.MediaAddresses) != 2 {
		t.Errorf("%+v %+v", c.Listen, c.RTPEngine)
	}
}

// A bad answer is said and asked again: it never ends the questions and never gets through.
func TestABadAnswerIsAskedAgain(t *testing.T) {
	l := []string{
		"Bad_Host", "", "sbc-1",
		"9", "2", "1", // no such disk; one that is too small
		"7", "1", "4095", "", "10.0.0.5", "10.0.0.0/24", "10.0.0.5/24", "10.9.9.9", "10.0.0.1", "0.0.0.0/0", "10.0.0.0/24",
		"1", // the management port again, without a VLAN: refused when the link is checked
		"", "192.0.2.10/24", "192.0.2.1",
		"2", "", "10.0.0.9/24", "", // a network of another link
		"2", "", "192.0.2.10/24", "192.0.2.1",
		"maybe", "n", "n",
		"dns.example", "", "10.0.0.2,10.0.0.2", "10.0.0.2",
		"Admin!", "admin", "short", "short", goodPassword, "another one entirely", goodPassword, goodPassword,
		"not a key", goodKey,
		"what", "install", "sdb", "install", "sda",
	}
	a, out, err := answer(t, host(), l...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c, err := a.Config()
	if err != nil || c.Validate() != nil {
		t.Fatalf("%v %v", err, c.Validate())
	}
	if a.Disk.Path != "/dev/sda" || a.Password != goodPassword {
		t.Errorf("%+v", a)
	}
}

// Nothing is installed when the operator says no, when the input ends, or when the disk's name is not typed.
func TestNothingIsInstalledWithoutTheWords(t *testing.T) {
	s := single()
	if _, _, err := answer(t, host(), append(append([]string{}, s[:len(s)-2]...), "cancel")...); !errors.Is(err, ErrCancelled) {
		t.Errorf("%v", err)
	}
	for i := range s {
		if _, _, err := answer(t, host(), s[:i]...); err == nil {
			t.Fatalf("the input ended after %d answers, and it was taken for complete", i)
		}
	}
}

func TestTheAnswersCanBeChangedAtTheSummary(t *testing.T) {
	s := single()
	again := append(append([]string{}, s[:len(s)-2]...), "change")
	s2 := single()
	s2[0] = "sbc-west-1"
	a, out, err := answer(t, host(), append(again, s2...)...)
	if err != nil || a.Hostname != "sbc-west-1" {
		t.Fatalf("%v %+v\n%s", err, a, out)
	}
}

// A disk with something on it can be used, and what it holds is said.
func TestADiskThatHoldsSomethingIsSaid(t *testing.T) {
	s := single()
	s[1], s[len(s)-1] = "3", "sdc"
	a, out, err := answer(t, host(), s...)
	if err != nil || a.Disk.Path != "/dev/sdc" || !strings.Contains(out, "holds: xfs") {
		t.Fatalf("%v %+v\n%s", err, a, out)
	}
}

func TestAHostThatCannotBeAnSBCIsRefusedFirst(t *testing.T) {
	h := host()
	h.NICs = h.NICs[:1]
	if _, _, err := answer(t, h, single()...); err != nil {
		if strings.Contains(err.Error(), "network port") {
			t.Error("one port is enough: the links can be VLANs")
		}
	}
	h.NICs = nil
	if _, _, err := answer(t, h, single()...); err == nil || !strings.Contains(err.Error(), "network port") {
		t.Errorf("%v", err)
	}
	h = host()
	h.Disks = h.Disks[1:2]
	if _, _, err := answer(t, h, single()...); err == nil || !strings.Contains(err.Error(), "disk") {
		t.Errorf("%v", err)
	}
}

// What a device says about itself reaches the operator's terminal: it cannot move the cursor or hide a line.
func TestTheNamesOfDevicesAreCleaned(t *testing.T) {
	h := host()
	h.Disks[0].Model = "EVIL\x1b[2J\r\nDISK"
	_, out, _ := answer(t, h, single()...)
	if strings.ContainsAny(out, "\x1b\r") {
		t.Errorf("%q", out)
	}
}
