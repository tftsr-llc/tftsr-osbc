// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package snmpagent

// The agent runs on Linux only.
func hostStatfs(string) (blocks, free, avail, size uint64, ok bool) {
	return 1000, 400, 300, 1 << 20, true
}
