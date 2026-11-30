// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !darwin

package cli

import (
	"errors"
	"os"
)

// IsTerminal says whether f is a terminal; not known on this system.
func IsTerminal(*os.File) bool { return false }

func echoOff(*os.File) (func(), error) {
	return nil, errors.New("no password prompt on this system: give the password on standard input")
}
