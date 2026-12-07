// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// SessionPassword is the password of the session database (docs/HA-REPLICATION.md, "Media sessions") of both nodes of a pair: derived from the pair's key with a
// label of its own, so that it is the same on both nodes without a second secret to pair, and is not the key, nor the key of the replication or the heartbeats.
// It is 64 hex characters (256 bits).
func SessionPassword(key []byte) (string, error) {
	if err := checkKey(key); err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("osbc-ha-session-db-v1"))
	return hex.EncodeToString(m.Sum(nil)), nil
}
