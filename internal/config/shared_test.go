// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// node2 is the other node of withHA's pair: the same shared part, its own links and its own ends of the paths.
func node2() Config {
	c := withHA()
	c.HA.NodeID = 2
	c.Interfaces[5].Addresses = []string{"172.16.0.2/30"}
	c.Interfaces[2].Addresses = []string{"10.0.0.6/24"}
	c.HA.Link = HAPath{Local: "172.16.0.2", Peer: "172.16.0.1"}
	c.HA.Second = HAPath{Local: "10.0.0.6", Peer: "10.0.0.5"}
	for i := range c.Interfaces {
		if c.Interfaces[i].Role == RoleService {
			c.Interfaces[i].Addresses = []string{"192.0.2.12/24", "192.0.2.13/24", "2001:db8::12/64"}
		}
	}
	c.HA.Fence.Address = "10.0.0.61"
	c.HA.Fence.SystemGUID = "2222aaaa-bbbb-cccc-dddd-eeeeffff0002"
	return c
}

func TestSplitAndJoinGiveBackTheConfiguration(t *testing.T) {
	for _, c := range []Config{withHA(), node2(), withNICs(), {}, {Logging: &Logging{RetentionDays: 90}}} {
		s, l, err := Split(c)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Join(s, l)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(c)
		b, _ := json.Marshal(got)
		if string(a) != string(b) {
			t.Errorf("the configuration did not come back:\n%s\n%s", a, b)
		}
	}
}

// What the two nodes keep apart is not in the shared part, and what they share is the same on both: that is what the digest of the shared part says.
func TestTheSharedPartOfTheTwoNodesIsTheSame(t *testing.T) {
	s1, l1, err := Split(withHA())
	if err != nil {
		t.Fatal(err)
	}
	s2, l2, err := Split(node2())
	if err != nil {
		t.Fatal(err)
	}
	if s1.Digest() != s2.Digest() {
		t.Error("the shared parts of the two nodes differ")
	}
	if reflect.DeepEqual(l1, l2) {
		t.Error("the local parts of the two nodes are the same")
	}
	b, _ := json.Marshal(s1)
	for _, own := range []string{"172.16.0.1", "10.0.0.5", "10.0.0.60", "node_id", "1111aaaa", "bmc-peer.cred", "interfaces", "eno"} {
		if strings.Contains(string(b), own) {
			t.Errorf("the shared part holds %q, which is the node's own", own)
		}
	}
}

func TestAChangeOfTheSharedPartChangesItsDigestAndALocalOneDoesNot(t *testing.T) {
	one := func() Config {
		c := withHA()
		c.Trunks = []Trunk{{Name: "a", Host: "203.0.113.5", Port: 5060, Transport: "udp"}}
		return c
	}
	base, _, _ := Split(one())
	c := one()
	c.Trunks[0].Port++
	changed, _, _ := Split(c)
	if base.Digest() == changed.Digest() {
		t.Error("a trunk changed and the digest did not")
	}
	c = one()
	c.HA.Fence.Address = "10.0.0.99"
	c.HA.Link.Local = "172.16.0.9"
	local, _, _ := Split(c)
	if base.Digest() != local.Digest() {
		t.Error("a local value changed the digest of the shared part")
	}
	c = one()
	c.HA.VIPs = []string{"192.0.2.21/24"}
	vip, _, _ := Split(c)
	if base.Digest() == vip.Digest() {
		t.Error("the virtual addresses are shared and did not change the digest")
	}
}

// The parts do not share memory with the configuration they came from.
func TestTheSplitIsACopy(t *testing.T) {
	c := withHA()
	c.Trunks = []Trunk{{Name: "a", Host: "203.0.113.5", Port: 5060, Transport: "udp"}}
	s, l, err := Split(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Trunks[0].Host = "198.51.100.99"
	c.Interfaces[4].Addresses[0] = "198.51.100.98/24"
	c.HA.VIPs[0] = "198.51.100.97/24"
	got, err := Join(s, l)
	if err != nil {
		t.Fatal(err)
	}
	if got.Trunks[0].Host == "198.51.100.99" || got.Interfaces[4].Addresses[0] == "198.51.100.98/24" || got.HA.VIPs[0] == "198.51.100.97/24" {
		t.Error("the parts alias the configuration")
	}
}

// A shared part that has an ha section meets a local part that has none (and the other way round): the joined configuration would not be a pair, and is refused.
func TestJoinRefusesPartsThatDoNotFit(t *testing.T) {
	s, l, _ := Split(withHA())
	l.HA = nil
	if _, err := Join(s, l); err == nil {
		t.Error("a pair's shared part joined a local part with no ha section")
	}
	s2, l2, _ := Split(withHA())
	s2.HA = nil
	if _, err := Join(s2, l2); err == nil {
		t.Error("a local ha section joined a shared part with none")
	}
	if _, _, err := Split(Config{HA: nil}); err != nil {
		t.Errorf("a single SBC: %v", err)
	}
}

// ParseShared is as strict as Parse: a field it does not know, a key twice, data after the document, and a document that is too large are refused.
func TestParseSharedIsStrict(t *testing.T) {
	s, _, _ := Split(withHA())
	b, _ := json.Marshal(s)
	if got, err := ParseShared(strings.NewReader(string(b))); err != nil || got.Digest() != s.Digest() {
		t.Fatalf("%v", err)
	}
	for name, doc := range map[string]string{
		"unknown":  `{"listen":{},"bogus":1}`,
		"local":    `{"interfaces":[]}`,
		"twice":    `{"timers":{},"timers":{}}`,
		"trailing": string(b) + `{}`,
		"null":     `null`,
		"array":    `[]`,
		"largeha":  `{"ha":{"node_id":1}}`,
	} {
		if _, err := ParseShared(strings.NewReader(doc)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := ParseShared(strings.NewReader(strings.Repeat(" ", MaxConfigBytes+1))); err == nil {
		t.Error("an oversized document was accepted")
	}
}
