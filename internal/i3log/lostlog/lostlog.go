// SPDX-License-Identifier: AGPL-3.0-only

// Package lostlog makes the LostQuery and LostResponse events of the queries the LoST sidecar puts to its servers (docs/I3-LOGGING.md).
package lostlog

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/capture"
	"github.com/tftsr-llc/tftsr-osbc/internal/lost"
)

const (
	// maxDatagram is the largest UDP payload over IPv4: an event is one datagram.
	maxDatagram = 65507
	// tooLarge is the status of an answer that does not fit in one.
	tooLarge = "too-large"
	// maxID is the longest id an event takes.
	maxID = 256
)

// Observer is the lost.Config.Observe of a sidecar: it hands each event, as its payload, to send, which must not wait. An exchange of a call without its
// identifiers is not one the record is kept of. A query that does not fit in a datagram has no events.
func Observer(elementID, agencyID string, send func([]byte)) func(lost.Exchange) {
	elementID = strings.ToLower(elementID)
	return func(x lost.Exchange) {
		if x.CallID == "" || x.IncidentTrackingID == "" {
			return
		}
		var r [12]byte
		_, _ = rand.Read(r[:]) // never fails
		id := "urn:emergency:uid:queryid:" + hex.EncodeToString(r[:])
		if len(id)+1+len(elementID) <= maxID { // an element's name can be longer than an id takes
			id += ":" + elementID
		}
		server := peer(x.Server)
		common := func(at time.Time) i3log.Common {
			return i3log.Common{Time: at, ElementID: elementID, AgencyID: agencyID, CallID: x.CallID, IncidentID: x.IncidentTrackingID,
				CallIDSIP: capture.CallIDText(x.SIPCallID), IPAddressPort: server}
		}
		deliver := func(e *i3log.Event, err error) bool {
			if err != nil {
				return false
			}
			b, err := e.Payload()
			if err != nil || len(b) > maxDatagram {
				return false
			}
			send(b)
			return true
		}
		query, err := i3log.NewBody(string(x.Request))
		if err != nil || !deliver(i3log.NewLostQuery(common(x.Sent), i3log.Outgoing, id, query)) {
			return
		}
		// the answer itself when it can be carried, else why there is none
		status := x.Failure.String()
		if len(x.Response) > 0 {
			if body, err := i3log.NewBody(string(x.Response)); err == nil {
				if deliver(i3log.NewLostResponse(common(x.Received), i3log.Incoming, id, body, "")) {
					return
				}
				status = tooLarge
			}
		}
		deliver(i3log.NewLostResponse(common(x.Received), i3log.Incoming, id, i3log.Body{}, status))
	}
}

// peer is the server's address as an event takes it: a bracketed IPv6 address without a port, and a name with its final dot, are written without.
func peer(s string) string {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = s, ""
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if port == "" {
		return host
	}
	return net.JoinHostPort(host, port)
}
