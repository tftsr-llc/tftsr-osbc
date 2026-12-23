// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package main

import "syscall"

// syncAll writes everything the kernel holds to the disks.
func syncAll() { _ = syscall.Sync() }
