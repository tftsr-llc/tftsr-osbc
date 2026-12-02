// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package sigstatus

import "syscall"

// noFollow makes opening a path that is a link fail instead of following it, and opening a pipe not wait for a writer (the check of the open file
// then refuses it: a path that is a pipe must not hold the service at its start).
const noFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
