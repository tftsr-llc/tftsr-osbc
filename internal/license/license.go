// Package license implements TFTSR OSBC entitlements: the built-in free tier,
// and Ed25519-signed offline license files.
//
// Wire format: base64url(JSON) "." base64url(signature). The signature covers
// domain || JSON, so a signature made for any other purpose never verifies as a
// license. The JSON must be exactly what Sign emits (canonical), which rules out
// duplicate keys, case variants and unknown fields.
package license

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Feature is a licensable capability.
type Feature string

// Known features. Core, NENA and TLS are free; the rest need a license.
const (
	FeatureCore        Feature = "core"
	FeatureNENA        Feature = "nena"
	FeatureTLS         Feature = "tls"
	FeatureHA          Feature = "ha"
	FeatureTranscoding Feature = "transcoding"
	FeatureSIPREC      Feature = "siprec"
	FeatureClustering  Feature = "clustering"
	FeatureWebRTC      Feature = "webrtc"
)

const (
	// FreeSessions is the concurrent-call cap of the unlicensed tier.
	FreeSessions = 5
	// AnyHost marks a license that is deliberately not host-bound.
	AnyHost = "*"

	domain         = "TFTSR-OSBC-LICENSE-v1\x00"
	maxBlobBytes   = 16 << 10
	currentVersion = 1
)

var freeFeatures = []Feature{FeatureCore, FeatureNENA, FeatureTLS}

var known = map[Feature]bool{
	FeatureCore: true, FeatureNENA: true, FeatureTLS: true, FeatureHA: true,
	FeatureTranscoding: true, FeatureSIPREC: true, FeatureClustering: true, FeatureWebRTC: true,
}

// Entitlements describe what an installation may do. Field order is the
// canonical encoding order.
type Entitlements struct {
	Version     int       `json:"v"`
	ID          string    `json:"id"`
	Edition     string    `json:"edition"`
	HostID      string    `json:"host_id"` // normalised host ID or AnyHost; required
	MaxSessions int       `json:"max_sessions"`
	Features    []Feature `json:"features"`
	IssuedAt    time.Time `json:"issued_at"`
	Perpetual   bool      `json:"perpetual"`
	Expires     time.Time `json:"expires"` // zero iff Perpetual
}

// Free returns the built-in community entitlements (no license file).
func Free() Entitlements {
	return Entitlements{
		Version: currentVersion, Edition: "community", HostID: AnyHost,
		MaxSessions: FreeSessions, Features: append([]Feature(nil), freeFeatures...), Perpetual: true,
	}
}

// Has reports whether f is entitled.
func (e Entitlements) Has(f Feature) bool {
	for _, x := range e.Features {
		if x == f {
			return true
		}
	}
	return false
}

// ErrInvalid is returned for any license that fails validation, at issuance
// (Sign) or verification (Verify). The wrapped detail is for local logs only
// and must not be shown to SIP peers.
var ErrInvalid = errors.New("license: invalid")

func invalid(why string) error { return fmt.Errorf("%w: %s", ErrInvalid, why) }

// NormalizeHostID canonicalises a host ID before comparison or issuance.
func NormalizeHostID(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Sign serialises e canonically and signs it.
func Sign(priv ed25519.PrivateKey, e Entitlements) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", invalid("bad private key length")
	}
	if e.HostID != AnyHost && (e.HostID == "" || e.HostID != NormalizeHostID(e.HostID)) {
		return "", invalid("host id must be normalised and non-empty, or AnyHost")
	}
	if err := checkContent(e); err != nil {
		return "", err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("license: marshal: %w", err)
	}
	sig := ed25519.Sign(priv, append([]byte(domain), raw...))
	enc := base64.RawURLEncoding
	return enc.EncodeToString(raw) + "." + enc.EncodeToString(sig), nil
}

// Verify checks signature, canonical form, content rules, host binding and
// validity window. hostID must be the caller's normalised host ID (non-empty).
func Verify(pub ed25519.PublicKey, blob, hostID string, now time.Time) (Entitlements, error) {
	var zero Entitlements
	blob = strings.TrimSpace(blob)
	if len(blob) > maxBlobBytes || len(pub) != ed25519.PublicKeySize || hostID == "" ||
		hostID != NormalizeHostID(hostID) {
		return zero, invalid("input")
	}
	p, s, ok := strings.Cut(blob, ".")
	// Go's base64 decoder silently skips CR/LF even in Strict mode; reject them
	// so each license has exactly one textual form.
	if !ok || strings.Contains(s, ".") || strings.ContainsAny(blob, "\r\n") {
		return zero, invalid("malformed")
	}
	enc := base64.RawURLEncoding.Strict()
	raw, err1 := enc.DecodeString(p)
	sig, err2 := enc.DecodeString(s)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(pub, append([]byte(domain), raw...), sig) {
		return zero, invalid("bad signature")
	}
	e, err := decodeStrict(raw)
	if err != nil {
		return zero, err
	}
	if err := check(e, hostID, now); err != nil {
		return zero, err
	}
	for _, f := range freeFeatures { // a license never removes free-tier features
		if !e.Has(f) {
			e.Features = append(e.Features, f)
		}
	}
	return e, nil
}

func decodeStrict(raw []byte) (Entitlements, error) {
	var e Entitlements
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || dec.More() {
		return Entitlements{}, invalid("payload")
	}
	// Canonical check: rejects duplicate keys, case variants and odd encodings.
	if canon, err := json.Marshal(e); err != nil || !bytes.Equal(canon, raw) {
		return Entitlements{}, invalid("non-canonical payload")
	}
	return e, nil
}

// checkContent validates everything that does not depend on the verifying
// host or clock. Sign applies it too, so the issuer cannot produce a license
// that Verify would always reject.
func checkContent(e Entitlements) error {
	switch {
	case e.Version != currentVersion:
		return invalid("version")
	case e.ID == "" || e.Edition == "":
		return invalid("identity")
	case e.MaxSessions < FreeSessions:
		return invalid("session cap below free tier")
	case e.IssuedAt.IsZero():
		return invalid("missing issue time")
	case e.Perpetual != e.Expires.IsZero():
		return invalid("exactly one of perpetual or expires is required")
	case !e.Perpetual && !e.Expires.After(e.IssuedAt):
		return invalid("expires must be after issued_at")
	}
	seen := map[Feature]bool{}
	for _, f := range e.Features {
		if !known[f] {
			return invalid("unknown feature")
		}
		if seen[f] {
			return invalid("duplicate feature")
		}
		seen[f] = true
	}
	return nil
}

func check(e Entitlements, hostID string, now time.Time) error {
	if err := checkContent(e); err != nil {
		return err
	}
	switch {
	case e.HostID != AnyHost && e.HostID != hostID:
		return invalid("host mismatch")
	case now.Before(e.IssuedAt):
		return invalid("not yet valid")
	case !e.Perpetual && !now.Before(e.Expires):
		return invalid("expired")
	}
	return nil
}

// Limiter enforces the concurrent-session cap atomically.
type Limiter struct {
	mu     sync.Mutex
	max    int
	active int
}

// NewLimiter returns a limiter capped at e.MaxSessions.
func NewLimiter(e Entitlements) *Limiter { return &Limiter{max: e.MaxSessions} }

// TryAcquire admits one session if the cap allows it.
func (l *Limiter) TryAcquire() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active >= l.max {
		return false
	}
	l.active++
	return true
}

// Release frees one session; it never goes below zero.
func (l *Limiter) Release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active > 0 {
		l.active--
	}
}

// Active returns the current session count.
func (l *Limiter) Active() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.active
}
