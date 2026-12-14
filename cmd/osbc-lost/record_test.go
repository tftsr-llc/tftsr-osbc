// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/lost"
)

// With i3 logging the queries are handed to the logging service, a datagram an event; without it nothing is reported.
func TestTheQueriesAreHandedToTheLoggingService(t *testing.T) {
	l, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	c := testConfig("http://ecrf.example.com/lost")
	if observe, _, err := record(t.Context(), c, l.LocalAddr().String()); err != nil || observe != nil {
		t.Fatalf("without the section: %v", err)
	}
	c.I3Logging = &config.I3Logging{ElementID: "SBC1.example.com", AgencyID: "county.example.org"}
	observe, done, err := record(t.Context(), c, l.LocalAddr().String())
	if err != nil || observe == nil {
		t.Fatalf("with it: %v", err)
	}
	defer done()
	observe(lost.Exchange{CallID: "urn:emergency:uid:callid:abcdef0123456789:sbc1.example.com",
		IncidentTrackingID: "urn:emergency:uid:incidentid:0123456789abcdef:sbc1.example.com", SIPCallID: "a@b", Server: "192.0.2.9:443",
		Request: []byte("<findService/>"), Failure: lost.ReasonTimeout, Sent: time.Now(), Received: time.Now()})
	_ = l.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	for _, want := range []string{"LostQueryLogEvent", "LostResponseLogEvent"} {
		n, _, err := l.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(buf[:n]), want) {
			t.Errorf("want %s, got %s", want, buf[:n])
		}
	}
}
