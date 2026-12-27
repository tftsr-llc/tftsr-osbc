// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The file the wait before a shutdown reads is there only for a limit that is not the default.
func TestTheShutdownWaitIsAFileOfItsOwn(t *testing.T) {
	if got := ShutdownWaitFileContent(config.Config{}); got != "" {
		t.Errorf("%q", got)
	}
	c := config.Config{Timers: config.Timers{ShutdownWaitSeconds: 600}}
	if got := ShutdownWaitFileContent(c); got != "600\n" {
		t.Errorf("%q", got)
	}
}
