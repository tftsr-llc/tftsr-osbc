// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux || !(amd64 || arm64)

package main

import (
	"errors"
	"net/netip"
)

func openBatch(netip.Addr, int) (batcher, error) {
	return nil, errors.New("batched audio needs Linux on amd64 or arm64")
}
