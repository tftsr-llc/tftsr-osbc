// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package nettool

import (
	"context"
	"errors"
	"net"
)

var errHere = errors.New("only on the SBC")

func bindLink(uintptr, string) error { return errHere }

func setHops(*net.IPConn, bool, int) error { return errHere }

func packets(context.Context, string, []instr, func([]byte, int)) (int, error) { return 0, errHere }
