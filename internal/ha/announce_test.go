// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
)

var testMAC = net.HardwareAddr{0x02, 0x42, 0xac, 0x11, 0x00, 0x02}

func TestAGratuitousARPRequestAndReply(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.20")
	req, err := ARPFrame(testMAC, ip, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // to everyone
		0x02, 0x42, 0xac, 0x11, 0x00, 0x02, // from this node
		0x08, 0x06, // ARP
		0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, // ethernet, IPv4, request
		0x02, 0x42, 0xac, 0x11, 0x00, 0x02, 192, 0, 2, 20, // sender: this node, the address
		0, 0, 0, 0, 0, 0, 192, 0, 2, 20, // target: nobody, the same address
	}
	if !bytes.Equal(req, want) {
		t.Errorf("request\n got %x\nwant %x", req, want)
	}
	rep, _ := ARPFrame(testMAC, ip, true)
	if rep[21] != 2 || !bytes.Equal(rep[32:38], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
		t.Errorf("reply %x", rep)
	}
	if _, err := ARPFrame(testMAC, netip.MustParseAddr("2001:db8::1"), false); err == nil {
		t.Error("an IPv6 address in an ARP frame")
	}
	if _, err := ARPFrame(net.HardwareAddr{1, 2, 3}, ip, false); err == nil {
		t.Error("a short hardware address")
	}
}

func TestAnUnsolicitedNeighbourAdvertisement(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::20")
	p, err := NAPacket(testMAC, ip)
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 32 || p[0] != 136 || p[1] != 0 {
		t.Fatalf("%x", p)
	}
	if p[4] != 0x20 { // the override flag only: not solicited, not a router
		t.Errorf("flags %x", p[4])
	}
	if !bytes.Equal(p[8:24], ip.AsSlice()) {
		t.Errorf("target %x", p[8:24])
	}
	if p[24] != 2 || p[25] != 1 || !bytes.Equal(p[26:32], testMAC) {
		t.Errorf("option %x", p[24:])
	}
	// the checksum is over the pseudo header with the address as the source and all nodes as the destination
	if got, want := icmp6Checksum(ip, netip.MustParseAddr("ff02::1"), p), uint16(0); got != want {
		t.Errorf("the checksum does not verify: %x", got)
	}
	if _, err := NAPacket(testMAC, netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Error("an IPv4 address in an advertisement")
	}
}
