// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// topologyOurs is a pattern (for the script's regular expression, which has no escapes in a quoted string) of the addresses this SBC writes in a Record-Route
// line: every address its SIP listeners are opened on, an IPv6 address in brackets. The reply route keeps the lines that match it and no others (docs/TOPOLOGY.md).
func topologyOurs(c config.Config) string {
	var alt []string
	for _, a := range c.Listen.All() {
		q := strings.ReplaceAll(a, ".", "[.]")
		if strings.Contains(a, ":") {
			q = "[[]" + q + "[]]"
		}
		alt = append(alt, q)
	}
	return strings.Join(alt, "|")
}
