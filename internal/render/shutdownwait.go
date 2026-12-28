// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strconv"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// ShutdownWaitFile is the generated name of the limit of the wait before a shutdown (installed as /etc/osbc-shutdown/wait_seconds, internal/shutdown).
const ShutdownWaitFile = "shutdown-wait-seconds"

// ShutdownWaitFileContent is the file, or "" for the default. The value is a number that validation bounded.
func ShutdownWaitFileContent(c config.Config) string {
	if c.Timers.ShutdownWaitSeconds == 0 {
		return ""
	}
	return strconv.Itoa(c.Timers.ShutdownWait()) + "\n"
}
