// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package logfwd

import "syscall"

// noFollow makes opening a path that is a link fail instead of following it, and opening a pipe not wait for a writer (the check of the open file then
// refuses it).
const noFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
