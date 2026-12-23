// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import (
	"errors"
	"strconv"
)

// NewEngineID makes an engine ID (RFC 3411): the enterprise number with the first bit set, a format byte of 5 (octets an administrator assigns) and eight random
// octets.
func NewEngineID(enterprise string) ([]byte, error) {
	num, err := strconv.ParseUint(enterprise, 10, 31)
	if err != nil || num == 0 {
		return nil, errors.New("snmpv3: the enterprise number is not one")
	}
	id := make([]byte, 13)
	putBE32(id, uint32(num&0x7fffffff)|1<<31)
	id[4] = 5
	return id, fill(id[5:])
}
