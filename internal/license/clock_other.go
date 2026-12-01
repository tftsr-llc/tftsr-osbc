// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package license

import (
	"errors"
	"time"
)

// DefaultUptime is not known on this system: the guard then measures elapsed time by the clock moving forward.
func DefaultUptime() (string, time.Duration, error) {
	return "", 0, errors.New("license: the uptime is not known on this system")
}

// DefaultSynced says the clock is not known to be synchronised on this system.
func DefaultSynced() bool { return false }
