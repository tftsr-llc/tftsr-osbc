// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package snmpagent

import "syscall"

func hostStatfs(path string) (blocks, free, avail, size uint64, ok bool) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil || s.Frsize <= 0 {
		return 0, 0, 0, 0, false
	}
	return s.Blocks, s.Bfree, s.Bavail, uint64(s.Frsize), true
}
