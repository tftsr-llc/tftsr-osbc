// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package license

import (
	"errors"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// DefaultUptime gives the id of this boot and how long the host has been up, from the kernel (neither can be moved by setting the clock).
func DefaultUptime() (string, time.Duration, error) {
	id, err := readSmall("/proc/sys/kernel/random/boot_id", 128)
	if err != nil {
		return "", 0, err
	}
	up, err := readSmall("/proc/uptime", 128)
	if err != nil {
		return "", 0, err
	}
	return parseUptime(string(id), string(up))
}

// parseUptime reads the contents of boot_id and /proc/uptime.
func parseUptime(bootID, uptime string) (string, time.Duration, error) {
	bootID = strings.TrimSpace(bootID)
	f := strings.Fields(uptime)
	if bootID == "" || len(bootID) > 64 || len(f) == 0 {
		return "", 0, errors.New("license: no boot id or uptime")
	}
	s, err := strconv.ParseFloat(f[0], 64)
	if err != nil || s < 0 || s > 1e10 {
		return "", 0, errors.New("license: no uptime")
	}
	return bootID, time.Duration(s * float64(time.Second)), nil
}

// DefaultSynced says whether the kernel considers the clock synchronised with a time source (chrony and ntpd say so through adjtimex). Reading it
// takes no privilege; setting it takes root.
func DefaultSynced() bool {
	var tx syscall.Timex // Modes 0: only read
	state, err := syscall.Adjtimex(&tx)
	return syncedFrom(state, err, tx.Status)
}

// syncedFrom is the decision of DefaultSynced: the clock is synchronised when the call worked, the state is not the error state and the kernel's
// STA_UNSYNC bit is clear.
func syncedFrom(state int, err error, status int32) bool {
	const staUnsync = 0x0040
	const timeError = 5
	return err == nil && state >= 0 && state != timeError && status&staUnsync == 0
}
