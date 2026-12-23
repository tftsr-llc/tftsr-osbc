// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"strings"
)

const (
	// PrivateMemoryMB is the private memory of each Kamailio process of the service (-M). The script and the tables of the trunks are in it, in every process.
	PrivateMemoryMB = 192
	// CheckMemoryMB is what the check of a configuration (kamailio -c) gets. The check ends before the modules start and before the routes are set up, so a
	// configuration that only just passed with all of the service's memory could then fail to start, with calls up. It must fit in less.
	CheckMemoryMB = 144
	// amplePrivateMemoryMB is for a second check, which tells a configuration that is too large from a wrong one. It is not more, because calls may be up beside it.
	amplePrivateMemoryMB = 512
)

// ErrTooLarge is a configuration that is right and does not fit in the memory of the signalling service.
var ErrTooLarge = errors.New("the configuration is too large for the memory of the signalling service: use fewer trunks, routing rules or number rules, or give fewer trunks alternates, sources, lost_uris, emergency_reserved or preemption")

// CheckWithMemory runs the check of a configuration, which is given its private memory in megabytes. A refusal is ErrTooLarge when Kamailio says that this memory
// ran out, or when it says nothing here (the check of an upgrade writes to the journal) and the same check passes with ample memory.
func CheckWithMemory(check func(mb int) error) error {
	err := check(CheckMemoryMB)
	if err != nil && (strings.Contains(err.Error(), "could not allocate private memory") || check(amplePrivateMemoryMB) == nil) {
		return ErrTooLarge
	}
	return err
}
