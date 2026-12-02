// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import "crypto/rand"

func fill(b []byte) error {
	_, err := rand.Read(b)
	return err
}
