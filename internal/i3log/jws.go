// SPDX-License-Identifier: AGPL-3.0-only

package i3log

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/cloudflare/circl/sign/ed448"
)

// The two algorithms of NENA-STA-010.3f 5.10: signed with Ed448, and unsigned.
const (
	AlgEdDSA = "EdDSA"
	AlgNone  = "none"
)

// ErrNoAlgorithm is wrapped when no algorithm the service accepts is one this client can use.
var ErrNoAlgorithm = errors.New("i3log: no acceptable signing algorithm")

const maxJWSBytes = 1 << 20 // below the 1 MiB a Logging Service is expected to take

// JWS is a LogEvent in flat serialization (RFC 7515 7.2.2), the body of POST LogEvents. It holds the event's content in base64: it prints redacted.
type JWS struct{ p *[]byte }

// Bytes is the body to send. Do not change it and do not log it.
func (j JWS) Bytes() []byte {
	if j.p == nil {
		return nil
	}
	return *j.p
}

// Len is the size in bytes.
func (j JWS) Len() int { return len(j.Bytes()) }

func (JWS) String() string               { return redacted }
func (JWS) GoString() string             { return redacted }
func (JWS) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, redacted) }
func (JWS) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (JWS) MarshalJSON() ([]byte, error) { return redactedJSON, nil }
func (JWS) MarshalText() ([]byte, error) { return []byte(redacted), nil }

var protectedNone = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))

// Encode makes the JWS of an event: unsigned (AlgNone, an empty signature) or signed (AlgEdDSA, which needs the signer).
func Encode(e *Event, alg string, s *Signer) (JWS, error) {
	if e == nil || e.d == nil {
		return JWS{}, errors.New("i3log: no event")
	}
	payload := base64.RawURLEncoding.EncodeToString(e.d.payload)
	var protected, sig string
	switch alg {
	case AlgNone:
		protected = protectedNone
	case AlgEdDSA:
		if s == nil {
			return JWS{}, errors.New("i3log: a signed event needs a signer")
		}
		if s == nil || len(s.key) != ed448.PrivateKeySize || s.protected == "" {
			return JWS{}, errors.New("i3log: the signer is not loaded")
		}
		protected = s.protected
		sig = base64.RawURLEncoding.EncodeToString(ed448.Sign(s.key, []byte(protected+"."+payload), ""))
	default:
		return JWS{}, errors.New("i3log: only EdDSA and none are used")
	}
	b, err := json.Marshal(struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{protected, payload, sig})
	if err != nil || len(b) > maxJWSBytes {
		return JWS{}, fmt.Errorf("event: %w", ErrTooLarge)
	}
	return JWS{&b}, nil
}

// Policy is what a Logging Service's Versions answer allows: the algorithms of its serviceInfo.requiredAlgorithms that this client knows.
type Policy struct{ Algorithms []string }

type versionsDoc struct {
	Versions []struct {
		Major       int `json:"major"`
		Minor       int `json:"minor"`
		ServiceInfo struct {
			RequiredAlgorithms []string `json:"requiredAlgorithms"`
		} `json:"serviceInfo"`
	} `json:"versions"`
}

// ParseVersions reads the Versions answer (the caller bounds its size). Of the versions that name an algorithm this client uses, the highest is the
// one in force. Unknown algorithms are ignored; none known is an error.
func ParseVersions(body []byte) (Policy, error) {
	var d versionsDoc
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&d); err != nil {
		return Policy{}, errors.New("i3log: the Versions answer is not the expected JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Policy{}, errors.New("i3log: the Versions answer has data after the object")
	}
	var best []string
	bestMajor, bestMinor := -1, -1
	for _, v := range d.Versions {
		var known []string
		for _, a := range v.ServiceInfo.RequiredAlgorithms {
			if (a == AlgEdDSA || a == AlgNone) && !contains(known, a) {
				known = append(known, a)
			}
		}
		if len(known) == 0 {
			continue
		}
		if v.Major > bestMajor || v.Major == bestMajor && v.Minor > bestMinor {
			best, bestMajor, bestMinor = known, v.Major, v.Minor
		}
	}
	if best == nil {
		return Policy{}, fmt.Errorf("the Versions answer names no usable algorithm: %w", ErrNoAlgorithm)
	}
	return Policy{Algorithms: best}, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Choose prefers signing when there is a key and the service accepts it, else the unsigned form when it accepts that.
func (p Policy) Choose(haveKey bool) (string, error) {
	switch {
	case haveKey && contains(p.Algorithms, AlgEdDSA):
		return AlgEdDSA, nil
	case contains(p.Algorithms, AlgNone):
		return AlgNone, nil
	}
	return "", fmt.Errorf("the service requires signing and there is no key: %w", ErrNoAlgorithm)
}
