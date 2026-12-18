// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
)

var sessionPasswordRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TopologyKey is the key of the topology masking (docs/TOPOLOGY.md) of both nodes of a pair: derived from the password of the session database, which both
// have from the key of the pair, with a label of its own. Both nodes then read the headers the other one masked (a call that moves to the partner goes on with
// the addresses it had), and no second secret has to be paired. It is not the password, and not a key in use elsewhere. 64 hex characters.
func TopologyKey(sessionPassword string) (string, error) {
	if !sessionPasswordRe.MatchString(sessionPassword) {
		return "", errors.New("ha: the topology key is derived from the session database password, which is not one")
	}
	m := hmac.New(sha256.New, []byte(sessionPassword))
	m.Write([]byte("osbc-topology-mask-v1"))
	return hex.EncodeToString(m.Sum(nil)), nil
}
