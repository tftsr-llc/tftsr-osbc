// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package ha

import (
	"context"
	"errors"
	"net/netip"
)

func sendAnnounce(context.Context, string, netip.Addr) error {
	return errors.New("ha: announcing an address is done on Linux only")
}
