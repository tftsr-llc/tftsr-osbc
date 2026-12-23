// SPDX-License-Identifier: AGPL-3.0-only

package config

import "errors"

const (
	// PrivateMemoryMB is the private memory of each Kamailio process of the service (-M). The script and the tables of the trunks are in it, in every process.
	PrivateMemoryMB = 64
	// CheckMemoryMB is what the check of a configuration (kamailio -c) gets. The check ends before the modules start and before the routes are set up, so a
	// configuration that only just passed with all of the service's memory could then fail to start, with calls up. It must fit in less.
	CheckMemoryMB = 48
	// amplePrivateMemoryMB is room for any configuration: the check that still fails with it has found something else than the size.
	amplePrivateMemoryMB = 512
)

// ErrTooLarge is a configuration that is right and does not fit in the memory of the signalling service.
var ErrTooLarge = errors.New("the configuration is too large for the memory of the signalling service: use fewer trunks, routing rules or number rules, or fewer addresses and destinations in them")

// CheckWithMemory runs the check of a configuration, which is given its private memory in megabytes. A refusal is ErrTooLarge when the same check passes with ample
// memory: what Kamailio prints when the memory runs out depends on the place, and means nothing to an operator.
func CheckWithMemory(check func(mb int) error) error {
	err := check(CheckMemoryMB)
	if err != nil && check(amplePrivateMemoryMB) == nil {
		return ErrTooLarge
	}
	return err
}
