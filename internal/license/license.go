// SPDX-License-Identifier: AGPL-3.0-only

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

// Known features. Only core and TLS are free: the free tier is for small businesses that do not run 911 service,
// and every 911 feature is paid (owner decision, 2026-11-28). High availability, call recording (SIPREC), LoST
// routing and the NENA/911 features are Enterprise features, each with its own flag.
//
// FeatureNENA is the umbrella flag for the NENA i3 / 911 feature set (the emergency class and its protections,
// i3 event packages, i3 mutual-TLS PKI, MSRP text relay). It is not free and a license never gets it for free: it
// must list it. Give a separately sold 911 feature its own flag rather than reusing this one. Plain proxy
// behaviour (the SBC does not rewrite headers and bodies it does not own) is not a feature and is not gated.
// A license issued with "lost" is refused by a build that predates it, so the license server must not issue it
// to older hosts.
const (
	FeatureCore        Feature = "core"
	FeatureNENA        Feature = "nena"
	FeatureTLS         Feature = "tls"
	FeatureHA          Feature = "ha"
	FeatureTranscoding Feature = "transcoding"
	FeatureSIPREC      Feature = "siprec"
	FeatureLoST        Feature = "lost"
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

var freeFeatures = []Feature{FeatureCore, FeatureTLS}

var known = map[Feature]bool{
	FeatureCore: true, FeatureNENA: true, FeatureTLS: true, FeatureHA: true,
	FeatureTranscoding: true, FeatureSIPREC: true, FeatureLoST: true, FeatureClustering: true, FeatureWebRTC: true,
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

	// Set by a v2 license only; not part of the v1 wire format.
	Unlimited     bool  `json:"-"` // sessions are unlimited (MaxSessions is then UnlimitedSessions, so a limiter never refuses)
	SIPRECStreams Limit `json:"-"` // the SIPREC streams the license allows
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
	e, err := open(pub, blob, hostID)
	if err != nil {
		return zero, err
	}
	if err := check(e, hostID, now); err != nil {
		return zero, err
	}
	return withFree(e), nil
}

// split checks the shape of a license blob and returns the signed payload and the signature, without trusting either yet.
func split(pub ed25519.PublicKey, blob, hostID string) (payload, sig []byte, err error) {
	blob = strings.TrimSpace(blob)
	if len(blob) > maxBlobBytes || len(pub) != ed25519.PublicKeySize || hostID == "" ||
		hostID != NormalizeHostID(hostID) {
		return nil, nil, invalid("input")
	}
	p, s, ok := strings.Cut(blob, ".")
	// Go's base64 decoder silently skips CR/LF even in Strict mode; reject them
	// so each license has exactly one textual form.
	if !ok || strings.Contains(s, ".") || strings.ContainsAny(blob, "\r\n") {
		return nil, nil, invalid("malformed")
	}
	enc := base64.RawURLEncoding.Strict()
	raw, err1 := enc.DecodeString(p)
	sg, err2 := enc.DecodeString(s)
	if err1 != nil || err2 != nil || len(sg) != ed25519.SignatureSize {
		return nil, nil, invalid("bad signature")
	}
	return raw, sg, nil
}

// signedBy says whether sig is pub's signature of payload under the signature domain dom.
func signedBy(pub ed25519.PublicKey, dom string, payload, sig []byte) bool {
	return ed25519.Verify(pub, append([]byte(dom), payload...), sig)
}

// open checks the shape and the signature of a v1 license and decodes it. It checks nothing about time, the host
// or the content: those are the callers' policy.
func open(pub ed25519.PublicKey, blob, hostID string) (Entitlements, error) {
	raw, sig, err := split(pub, blob, hostID)
	if err != nil || !signedBy(pub, domain, raw, sig) {
		if err == nil {
			err = invalid("bad signature")
		}
		return Entitlements{}, err
	}
	return decodeStrict(raw)
}

// withFree adds the free-tier features: a license never removes them. It also holds a trial to the free tier's number of calls, whatever its file says.
func withFree(e Entitlements) Entitlements {
	if isEvaluation(e) {
		e.MaxSessions, e.Unlimited = FreeSessions, false
	}
	for _, f := range freeFeatures {
		if !e.Has(f) {
			e.Features = append(e.Features, f)
		}
	}
	return e
}

// GracePeriod is how long an expired Enterprise license keeps working (owner decision, 2026-11-28: 90 days). It
// exists so that a lapsed renewal cannot end 911 service by itself. The caller must tell the operator loudly the
// whole time: the license is expired and the system is not operating under a valid license. After the grace
// period the host falls back to the free tier, which has no 911 features.
const GracePeriod = 90 * 24 * time.Hour

// Editions. The set is closed and matched exactly (the license is canonical JSON, so no case folding is needed):
// a label the code does not know, a typo or a renamed trial, is refused at issuance instead of quietly becoming an
// Enterprise-class license with a grace period. A new edition needs a new build.
const (
	EditionEnterprise = "enterprise"
	// EditionEvaluation is a trial: at most MaxEvaluation, never perpetual, bound to one host, and with no grace
	// period (the grace period is for paying customers).
	EditionEvaluation = "evaluation"
	MaxEvaluation     = 30 * 24 * time.Hour
)

func isEvaluation(e Entitlements) bool { return e.Edition == EditionEvaluation }

// State is where a license stands at a given time.
type State string

// License states.
const (
	StateActive  State = "active"  // valid
	StateGrace   State = "grace"   // expired, still fully working until GraceEnds; notify
	StateExpired State = "expired" // grace period over: the free tier applies
	// StateSupportEnded is a perpetual license whose included updates and support have ended (updates_until has passed): every feature keeps
	// working, nothing is taken away from a running install; only a newer build than updates_until is refused (by the upgrade tool).
	StateSupportEnded State = "support_ended"
	// StateBuildGrace is a perpetual license on a build outside its period (released after updates_until, or of a higher major than the
	// license covers): fully working for GracePeriod after the build's RELEASE date (so reinstalling never restarts it), loud notices, then the
	// free tier.
	StateBuildGrace State = "build_grace"
	// StateBuildNotCovered is the end of StateBuildGrace: the perpetual license is still valid, but this build is not covered by it (a later
	// major, or released after the end of its updates), so the free tier applies. The cure is to install a covered build, not to renew.
	StateBuildNotCovered State = "build_not_covered"
	// StateClockLocked is a license whose clock was found behind the highest time the host has seen, and nobody put it right within ClockGrace:
	// the free tier applies until the clock is right (time synchronisation) or an administrator acknowledges the rollback.
	StateClockLocked State = "clock_locked"
)

// Status is the result of Evaluate.
type Status struct {
	State        State
	Entitlements Entitlements // what the host may do now (Free() once expired)
	Expires      time.Time    // when the license expired or will expire (zero if perpetual)
	GraceEnds    time.Time    // end of the grace period (zero while active)
	// UpdatesUntil is the end of the updates and support a perpetual v2 license includes (zero for any other license).
	UpdatesUntil time.Time
}

// Evaluate is Verify with the grace period: a license that has expired less than GracePeriod ago still carries
// all its features and capacity (StateGrace), and one that expired longer ago yields the free tier
// (StateExpired). A bad signature, another host's license or a license that is not yet valid is still an error.
// It reads v1 and v2 licenses and judges a perpetual v2 license against this build (CurrentBuild).
func Evaluate(pub ed25519.PublicKey, blob, hostID string, now time.Time) (Status, error) {
	return evaluateWith(pub, blob, hostID, now, CurrentBuild)
}

// EvaluateBuild is Evaluate for a given build (the one a test or an installer asks about).
func EvaluateBuild(pub ed25519.PublicKey, blob, hostID string, now time.Time, b Build) (Status, error) {
	return evaluateWith(pub, blob, hostID, now, func() (Build, error) { return b, nil })
}

// evaluateWith dispatches on the signature domain that verifies. The build is asked for only when a license needs it (a perpetual v2 license),
// so a malformed build (a typo in the release pipeline) cannot take down licenses that do not depend on it.
func evaluateWith(pub ed25519.PublicKey, blob, hostID string, now time.Time, build func() (Build, error)) (Status, error) {
	raw, sig, err := split(pub, blob, hostID)
	if err != nil {
		return Status{}, err
	}
	switch {
	case signedBy(pub, domain, raw, sig):
		e, err := decodeStrict(raw)
		if err != nil {
			return Status{}, err
		}
		return evaluateV1(e, hostID, now)
	case signedBy(pub, domainV2, raw, sig):
		e, err := decodeStrictV2(raw)
		if err != nil {
			return Status{}, err
		}
		return evaluateV2(e, hostID, now, build)
	}
	return Status{}, invalid("bad signature")
}

func evaluateV1(e Entitlements, hostID string, now time.Time) (Status, error) {
	if err := checkBinding(e, hostID, now); err != nil {
		return Status{}, err
	}
	e = withFree(e)
	if e.Perpetual || now.Before(e.Expires) {
		return Status{State: StateActive, Entitlements: e, Expires: e.Expires}, nil
	}
	if isEvaluation(e) {
		return Status{State: StateExpired, Entitlements: Free(), Expires: e.Expires, GraceEnds: e.Expires}, nil
	}
	end := e.Expires.Add(GracePeriod)
	if now.Before(end) {
		return Status{State: StateGrace, Entitlements: e, Expires: e.Expires, GraceEnds: end}, nil
	}
	return Status{State: StateExpired, Entitlements: Free(), Expires: e.Expires, GraceEnds: end}, nil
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
	case e.Edition != EditionEnterprise && e.Edition != EditionEvaluation:
		return invalid("unknown edition")
	case e.MaxSessions < FreeSessions:
		return invalid("session cap below free tier")
	case e.IssuedAt.IsZero():
		return invalid("missing issue time")
	case e.Perpetual != e.Expires.IsZero():
		return invalid("exactly one of perpetual or expires is required")
	case !e.Perpetual && !e.Expires.After(e.IssuedAt):
		return invalid("expires must be after issued_at")
	case isEvaluation(e) && (e.Perpetual || e.HostID == AnyHost):
		return invalid("an evaluation license is never perpetual and is bound to one host")
	// Round(0) drops the monotonic clock reading time.Now() carries (JSON drops it too), so Sign and Verify
	// compare the same wall-clock duration.
	case isEvaluation(e) && e.Expires.Round(0).Sub(e.IssuedAt.Round(0)) > MaxEvaluation:
		return invalid("an evaluation license is at most 30 days")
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

// checkBinding checks everything but expiry: content, the host and the start of validity.
func checkBinding(e Entitlements, hostID string, now time.Time) error {
	if err := checkContent(e); err != nil {
		return err
	}
	switch {
	case e.HostID != AnyHost && e.HostID != hostID:
		return invalid("host mismatch")
	case now.Before(e.IssuedAt):
		return invalid("not yet valid")
	}
	return nil
}

func check(e Entitlements, hostID string, now time.Time) error {
	if err := checkBinding(e, hostID, now); err != nil {
		return err
	}
	if !e.Perpetual && !now.Before(e.Expires) {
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
