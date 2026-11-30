// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
)

// License v2 (docs/LICENSE-V2.md): what v1 cannot say. A v2 license is signed under its own domain, so a v1 verifier never reads one (its
// signature does not verify, the safe direction) and a v2 payload can never pass as v1 or as any other signed object. This is the
// entitlements part: the key chain (issuer certificates, revocation) comes with its own change, and until it does a v2 license is signed by
// the vendor key itself.

const (
	// Editions of v2. The set is closed. A v1 "enterprise" license is read as business by the callers that care (the edition is a label).
	EditionBusiness = "business" // capacity packs
	EditionPSAP     = "psap"     // unlimited sessions, one-time or subscription
	EditionLab      = "lab"      // development and conformance testing: LabSessions sessions, every feature, never live 911 traffic

	// LabSessions is the session cap of a lab license.
	LabSessions = 2

	// UnlimitedSessions is the MaxSessions an unlimited license gets, so that the limiter never refuses a call.
	UnlimitedSessions = 1 << 30

	maxLimit = 1_000_000
	domainV2 = "TFTSR-OSBC-LICENSE-v2\x00"
)

// Limit is a capacity: a number of 0 to a million, or unlimited. In JSON it is a number or the word "unlimited", nothing else.
type Limit struct {
	N         int
	Unlimited bool
}

// Count is a limited capacity of n.
func Count(n int) Limit { return Limit{N: n} }

// Unlimited is the capacity that has no bound (an edition psap only).
var Unlimited = Limit{Unlimited: true}

var limitRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,6})$`)

// MarshalJSON writes the number or "unlimited".
func (l Limit) MarshalJSON() ([]byte, error) {
	if l.Unlimited {
		return []byte(`"unlimited"`), nil
	}
	return []byte(strconv.Itoa(l.N)), nil
}

// UnmarshalJSON reads a plain whole number (no sign, fraction, exponent or leading zero) up to a million, or exactly "unlimited".
func (l *Limit) UnmarshalJSON(b []byte) error {
	if string(b) == `"unlimited"` {
		*l = Unlimited
		return nil
	}
	if !limitRe.Match(b) {
		return errors.New("a limit is a whole number of at most a million, or the word unlimited")
	}
	n, _ := strconv.Atoi(string(b))
	if n > maxLimit {
		return errors.New("a limit is at most a million")
	}
	*l = Count(n)
	return nil
}

// Limits are the capacities of a license. Positions are not counted: a PSAP is sold unlimited positions.
type Limits struct {
	Sessions      Limit  `json:"sessions"`
	SIPRECStreams *Limit `json:"siprec_streams,omitempty"`
}

// EntitlementsV2 is a v2 license. The field order is the canonical encoding order.
type EntitlementsV2 struct {
	Version  int       `json:"v"`
	ID       string    `json:"id"`
	Edition  string    `json:"edition"`
	Features []Feature `json:"features"`
	Limits   Limits    `json:"limits"`
	// HostID is one normalised host id or AnyHost; a pair license (HA) lists exactly two hosts in HostIDs instead.
	HostID    string     `json:"host_id,omitempty"`
	HostIDs   []string   `json:"host_ids,omitempty"`
	IssuedAt  time.Time  `json:"issued_at"`
	Perpetual bool       `json:"perpetual,omitempty"`
	Expires   *time.Time `json:"expires,omitempty"`
	// Major and UpdatesUntil are for perpetual licenses only: the major version the license covers, and the end of the updates and
	// support it includes. Builds of a higher major, or released later, are outside its period.
	Major        int        `json:"major,omitempty"`
	UpdatesUntil *time.Time `json:"updates_until,omitempty"`
}

// SignV2 serialises e canonically and signs it, after the checks of issuance: the issuer cannot produce a license that Evaluate would
// always refuse.
func SignV2(priv ed25519.PrivateKey, e EntitlementsV2) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", invalid("bad private key length")
	}
	if err := checkContentV2(e); err != nil {
		return "", err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("license: marshal: %w", err)
	}
	sig := ed25519.Sign(priv, append([]byte(domainV2), raw...))
	enc := base64.RawURLEncoding
	return enc.EncodeToString(raw) + "." + enc.EncodeToString(sig), nil
}

func decodeStrictV2(raw []byte) (EntitlementsV2, error) {
	var e EntitlementsV2
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || dec.More() {
		return EntitlementsV2{}, invalid("payload")
	}
	// Canonical check: rejects duplicate keys, case variants and odd encodings.
	if canon, err := json.Marshal(e); err != nil || !bytes.Equal(canon, raw) {
		return EntitlementsV2{}, invalid("non-canonical payload")
	}
	return e, nil
}

// paid are the features a lab license must carry: all that are not free.
var paid = []Feature{FeatureNENA, FeatureHA, FeatureTranscoding, FeatureSIPREC, FeatureLoST, FeatureClustering, FeatureWebRTC}

func hostOK(h string) bool { return h != "" && h != AnyHost && h == NormalizeHostID(h) }

// checkContentV2 validates everything that does not depend on the verifying host or the clock (docs/LICENSE-V2.md, "Rules").
func checkContentV2(e EntitlementsV2) error {
	if e.Version != 2 {
		return invalid("version")
	}
	if e.ID == "" {
		return invalid("identity")
	}
	switch e.Edition {
	case EditionBusiness, EditionPSAP, EditionEvaluation, EditionLab:
	default:
		return invalid("unknown edition")
	}
	if e.IssuedAt.IsZero() {
		return invalid("missing issue time")
	}
	if err := checkHostsV2(e); err != nil {
		return err
	}
	if err := checkFeaturesAndLimits(e); err != nil {
		return err
	}
	return checkPeriodV2(e)
}

func checkHostsV2(e EntitlementsV2) error {
	pair := len(e.HostIDs) > 0
	switch {
	case pair && e.HostID != "":
		return invalid("a license names one host or a pair, not both")
	case !pair && e.HostID == "":
		return invalid("no host")
	case !pair && e.HostID != AnyHost && !hostOK(e.HostID):
		return invalid("host id must be normalised and non-empty, or AnyHost")
	case pair && (len(e.HostIDs) != 2 || !hostOK(e.HostIDs[0]) || !hostOK(e.HostIDs[1]) || e.HostIDs[0] == e.HostIDs[1]):
		return invalid("a pair license names exactly two different normalised hosts")
	case pair && (e.Edition == EditionEvaluation || e.Edition == EditionLab):
		return invalid("an evaluation or lab license is bound to one host")
	case !pair && e.HostID == AnyHost && (e.Edition == EditionEvaluation || e.Edition == EditionLab || e.Perpetual):
		return invalid("an evaluation, lab or perpetual license is bound to its host")
	}
	return nil
}

func checkFeaturesAndLimits(e EntitlementsV2) error {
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
	s := e.Limits.Sessions
	switch {
	case s.Unlimited && (e.Edition != EditionPSAP || e.HostID == AnyHost):
		return invalid("unlimited sessions are for the psap edition and need a host")
	case !s.Unlimited && (s.N < 0 || s.N > maxLimit):
		return invalid("sessions out of range")
	case e.Edition == EditionLab && (s.Unlimited || s.N != LabSessions):
		return invalid("a lab license has exactly two sessions")
	case e.Edition != EditionLab && !s.Unlimited && s.N < FreeSessions:
		return invalid("session cap below free tier")
	}
	if st := e.Limits.SIPRECStreams; st != nil {
		switch {
		case !seen[FeatureSIPREC]:
			return invalid("siprec streams without the siprec feature")
		case st.Unlimited && (e.Edition != EditionPSAP || e.HostID == AnyHost):
			return invalid("unlimited siprec streams are for the psap edition and need a host")
		case !st.Unlimited && (st.N < 0 || st.N > maxLimit):
			return invalid("siprec streams out of range")
		}
	}
	if e.Edition == EditionLab {
		for _, f := range paid {
			if !seen[f] {
				return invalid("a lab license has every feature")
			}
		}
	}
	return nil
}

func checkPeriodV2(e EntitlementsV2) error {
	switch {
	case e.Perpetual != (e.Expires == nil):
		return invalid("exactly one of perpetual or expires is required")
	case e.Expires != nil && !e.Expires.After(e.IssuedAt):
		return invalid("expires must be after issued_at")
	case !e.Perpetual && (e.Major != 0 || e.UpdatesUntil != nil):
		return invalid("a subscription is not tied to a major or to an update period")
	case e.Perpetual && (e.Major < 1 || e.UpdatesUntil == nil || !e.UpdatesUntil.After(e.IssuedAt)):
		return invalid("a perpetual license names the major it covers and the end of its updates")
	case e.Perpetual && (e.Edition == EditionEvaluation || e.Edition == EditionLab):
		return invalid("an evaluation or lab license is never perpetual")
	// Round(0) drops the monotonic clock reading time.Now() carries (JSON drops it too).
	case e.Edition == EditionEvaluation && e.Expires.Round(0).Sub(e.IssuedAt.Round(0)) > MaxEvaluation:
		return invalid("an evaluation license is at most 30 days")
	case e.Edition == EditionLab && e.Expires.After(e.IssuedAt.AddDate(1, 0, 0)):
		return invalid("a lab license is at most one year")
	}
	return nil
}

// runtimeEntitlements is what the host may do under e, for the host hostID.
func runtimeEntitlements(e EntitlementsV2, hostID string) Entitlements {
	out := Entitlements{
		Version: 2, ID: e.ID, Edition: e.Edition, HostID: e.HostID, MaxSessions: e.Limits.Sessions.N,
		Features: append([]Feature(nil), e.Features...), IssuedAt: e.IssuedAt, Perpetual: e.Perpetual,
	}
	if len(e.HostIDs) > 0 {
		out.HostID = hostID // the pair's member this host is
	}
	if e.Expires != nil {
		out.Expires = *e.Expires
	}
	if e.Limits.Sessions.Unlimited {
		out.Unlimited, out.MaxSessions = true, UnlimitedSessions
	}
	if e.Limits.SIPRECStreams != nil {
		out.SIPRECStreams = *e.Limits.SIPRECStreams
	}
	return withFree(out)
}

func evaluateV2(e EntitlementsV2, hostID string, now time.Time, build func() (Build, error)) (Status, error) {
	if err := checkContentV2(e); err != nil {
		return Status{}, err
	}
	switch {
	case e.HostID != "" && e.HostID != AnyHost && e.HostID != hostID:
		return Status{}, invalid("host mismatch")
	case len(e.HostIDs) > 0 && e.HostIDs[0] != hostID && e.HostIDs[1] != hostID:
		return Status{}, invalid("host mismatch")
	case now.Before(e.IssuedAt):
		return Status{}, invalid("not yet valid")
	}
	ent := runtimeEntitlements(e, hostID)
	if !e.Perpetual {
		return subscriptionStatus(e, ent, now), nil
	}
	b, err := build()
	if err != nil {
		return Status{}, invalid("this build's version and release date are not valid, so a perpetual license cannot be judged against it: " + err.Error())
	}
	until := *e.UpdatesUntil
	st := Status{Entitlements: ent, UpdatesUntil: until}
	outOfMajor := b.Major != 0 && b.Major > e.Major
	outOfDate := !b.Released.IsZero() && b.Released.After(until)
	switch {
	case outOfMajor || outOfDate:
		// A build the license does not cover. It keeps working for GracePeriod after the build's own release date, so that reinstalling
		// never restarts the clock; a build with no release date has no such period.
		if b.Released.IsZero() {
			st.State, st.Entitlements = StateBuildNotCovered, Free()
			return st, nil
		}
		st.GraceEnds = b.Released.Add(GracePeriod)
		if now.Before(st.GraceEnds) {
			st.State = StateBuildGrace
			return st, nil
		}
		st.State, st.Entitlements = StateBuildNotCovered, Free()
	case now.After(until):
		st.State = StateSupportEnded
	default:
		st.State = StateActive
	}
	return st, nil
}

func subscriptionStatus(e EntitlementsV2, ent Entitlements, now time.Time) Status {
	exp := *e.Expires
	if now.Before(exp) {
		return Status{State: StateActive, Entitlements: ent, Expires: exp}
	}
	if e.Edition == EditionEvaluation || e.Edition == EditionLab {
		return Status{State: StateExpired, Entitlements: Free(), Expires: exp, GraceEnds: exp}
	}
	end := exp.Add(GracePeriod)
	if now.Before(end) {
		return Status{State: StateGrace, Entitlements: ent, Expires: exp, GraceEnds: end}
	}
	return Status{State: StateExpired, Entitlements: Free(), Expires: exp, GraceEnds: end}
}

// Build says which build is running, as far as a perpetual license cares: its major version and its release date. The zero Build is a
// development build (built from the source tree, not released): it is not judged.
type Build struct {
	Major    int
	Released time.Time
}

var (
	versionRe     = regexp.MustCompile(`^([1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)
	releaseDateRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// BuildFrom reads a build's version (X.Y.Z) and release date (YYYY-MM-DD). "dev" with no date is a development build. Anything else that is
// not exactly a version with a date is an error: a release build with a typo must not slip past the license's period.
func BuildFrom(version, released string) (Build, error) {
	if version == "dev" && released == "" {
		return Build{}, nil
	}
	m := versionRe.FindStringSubmatch(version)
	if m == nil {
		return Build{}, errors.New("the version must be X.Y.Z (or dev, with no release date)")
	}
	if !releaseDateRe.MatchString(released) {
		return Build{}, errors.New("a release build needs a release date YYYY-MM-DD")
	}
	d, err := time.Parse("2006-01-02", released)
	if err != nil {
		return Build{}, errors.New("the release date is not a date")
	}
	major, _ := strconv.Atoi(m[1])
	return Build{Major: major, Released: d}, nil
}

// CurrentBuild is the running build, from buildinfo.Version and buildinfo.ReleaseDate (set at link time).
func CurrentBuild() (Build, error) { return BuildFrom(buildinfo.Version, buildinfo.ReleaseDate) }

// V2Notice is what an operator is told in every place that looks (the journal of the helper, the status, `osbc-license show`) for the states
// a v2 license adds; empty for any other state. updatesUntil is the end of the license's updates and graceEnds the end of a build's grace
// (either may be zero). The words are shared so that they never disagree.
func V2Notice(state State, updatesUntil, graceEnds time.Time) string {
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02") }
	until := ""
	if !updatesUntil.IsZero() {
		until = " (builds released up to " + day(updatesUntil) + ", of the major version the license covers)"
	}
	switch state {
	case StateBuildGrace:
		end := ""
		if !graceEnds.IsZero() {
			end = " until " + day(graceEnds)
		}
		return "this build is outside the period the license covers" + until + ": it works with every feature" + end +
			", and then falls back to the free tier; install a build the license covers, or renew the license"
	case StateBuildNotCovered:
		return "this build is not covered by the license" + until + ": the license is valid, but this build is outside its period and the free tier applies; " +
			"install a build the license covers (or renew the updates)"
	case StateSupportEnded:
		on := ""
		if !updatesUntil.IsZero() {
			on = " on " + day(updatesUntil)
		}
		return "the updates and support included with this license ended" + on + ": the system keeps working with every feature, " +
			"but a build released after that date is not covered"
	}
	return ""
}
