// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package auditfwd

import "net"

// unsent cannot be asked on this system: the forwarder relies on the liveness check alone.
func unsent(net.Conn) (int, bool) { return 0, false }
