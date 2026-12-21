// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// The sealed class of the replication transport. Most of what the pair exchanges carries nothing secret and is only authenticated (docs/HA-REPLICATION.md); the
// users, their password hashes, the API token hashes and the login sessions are secrets, so a request whose first byte is SealedClass is also encrypted:
//
//   - the management service puts SealedClass before a JSON document (a plain request starts with '{', so the two cannot be mistaken); osbc-ha, which alone holds the
//     key, encrypts what follows and sends SealedClass, a fresh random nonce and the AES-256-GCM text of it as the frame's payload (inside the frame's MAC, which
//     still binds the sequence number);
//   - the answer to a sealed request is sealed too; a refusal is a reason (never a secret) and stays plain;
//   - the receiving osbc-ha opens the frame and hands the management service SealedClass followed by the plain text: only osbc-ha can put that byte there, since a
//     frame that starts with it is always opened and a frame that does not open is dropped. The receiver therefore knows its secret data came encrypted, and a
//     peer cannot send it in the clear.
//
// The cipher key is derived from the key of this connection (derived in turn from the pair's key with the fresh nonces of the handshake), with a label of its own
// and a separate key for each direction, so it is never the key of a MAC, and a frame of one connection or direction is no use in another. Its additional data names
// the sequence number and the two node ids.
const (
	// SealedClass is the first byte of a request that is sent encrypted.
	SealedClass byte = 0x01

	sealNonce = 12
	sealLabel = "osbc-ha-sealed-v1"
)

// sealKey is the cipher key of one direction (the sequence number of the frame: 0 for the request, 1 for the answer) of a connection.
func sealKey(ks []byte, seq byte) []byte {
	m := hmac.New(sha256.New, ks)
	m.Write([]byte(sealLabel))
	m.Write([]byte{seq})
	return m.Sum(nil)
}

func sealAEAD(ks []byte, seq byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(sealKey(ks, seq))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func sealAAD(seq byte, nodeIDs []byte) []byte {
	return append(append([]byte(sealLabel), seq), nodeIDs...)
}

// sealPayload makes the payload of a sealed frame: SealedClass, the nonce, and the encrypted and authenticated text.
func sealPayload(ks []byte, seq byte, nodeIDs, plain []byte) ([]byte, error) {
	g, err := sealAEAD(ks, seq)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+sealNonce, 1+sealNonce+len(plain)+g.Overhead())
	out[0] = SealedClass
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, err
	}
	return g.Seal(out, out[1:1+sealNonce], plain, sealAAD(seq, nodeIDs)), nil
}

// openPayload is the inverse of sealPayload.
func openPayload(ks []byte, seq byte, nodeIDs, payload []byte) ([]byte, error) {
	g, err := sealAEAD(ks, seq)
	if err != nil {
		return nil, err
	}
	if len(payload) < 1+sealNonce+g.Overhead() || payload[0] != SealedClass {
		return nil, errors.New("ha: a sealed frame that is too short")
	}
	plain, err := g.Open(nil, payload[1:1+sealNonce], payload[1+sealNonce:], sealAAD(seq, nodeIDs))
	if err != nil {
		return nil, errors.New("ha: a sealed frame that does not open")
	}
	return plain, nil
}

func isSealed(b []byte) bool { return len(b) > 0 && b[0] == SealedClass }
