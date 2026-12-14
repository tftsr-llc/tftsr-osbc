// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"net"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/lostlog"
	"github.com/tftsr-llc/tftsr-osbc/internal/lost"
)

// record is what tells the i3 logging service of each query (docs/I3-LOGGING.md): nil without an i3_logging section. to is the loopback address the service
// listens on. A datagram to this host does not wait, and one the service is not there to take is lost: routing never depends on the record.
func record(ctx context.Context, c config.Config, to string) (func(lost.Exchange), func(), error) {
	l := c.I3Logging
	if l == nil {
		return nil, func() {}, nil
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", to)
	if err != nil {
		return nil, nil, fmt.Errorf("the i3 logging service's port: %w", err)
	}
	observe := lostlog.Observer(l.ElementID, l.AgencyID, func(b []byte) { _, _ = conn.Write(b) })
	return observe, func() { _ = conn.Close() }, nil
}
