// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package sigstatus

import "syscall"

// noFollow makes opening a path that is a link fail instead of following it.
const noFollow = syscall.O_NOFOLLOW
