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

// EchoOff is not available on this system.
func EchoOff(f *os.File) (func(), error) { return echoOff(f) }

// RawMode is not available on this system: the shell reads plain lines.
func RawMode(*os.File) (func(), error) { return nil, errors.New("no line editing on this system") }

// TerminalWidth is not known on this system.
func TerminalWidth(*os.File) int { return 0 }

// FlushInput does nothing on this system.
func FlushInput(*os.File) {}

// PendingInput is not known on this system.
func PendingInput(*os.File) int { return -1 }
