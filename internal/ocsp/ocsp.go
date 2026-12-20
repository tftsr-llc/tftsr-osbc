// SPDX-License-Identifier: AGPL-3.0-only

// Package ocsp asks the responder the configuration names whether a peer's certificate is revoked (RFC 6960). Rules, from the owner: the responder is the address
// in the configuration, never one a certificate carries; the answer must be signed by the certificate's issuer (or by a responder the issuer delegated to);
// an answer is kept until it ends and is asked for again every six hours.
package ocsp

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"time"
)

const (
	// MaxResponse is the most bytes read from a responder.
	MaxResponse = 1 << 20
	// MaxLifetime is the longest an answer may say it is valid: a longer one is an answer nobody will ask for again.
	MaxLifetime = 10 * 24 * time.Hour
	// RefreshEvery is how often a certificate is asked about again (the owner's rule: every 6 hours).
	RefreshEvery = 6 * time.Hour
	skew         = 5 * time.Minute
	maxRequest   = 4096
)

// Status of a certificate as the responder says it.
type Status string

const (
	Good    Status = "good"
	Revoked Status = "revoked"
)

// State of a kept answer.
type State string

const (
	Missing State = "missing" // nothing kept
	Valid   State = "valid"
	Stale   State = "stale"   // less than a quarter of its life is left: asking again is failing
	Expired State = "expired" // it has ended
)

// Result is a verified answer about one certificate.
type Result struct {
	Status     Status    `json:"status,omitempty"`
	ThisUpdate time.Time `json:"this_update,omitzero"`
	NextUpdate time.Time `json:"next_update,omitzero"`
	RevokedAt  time.Time `json:"revoked_at,omitzero"`
}

// State says whether the answer still holds at the given time.
func (r Result) State(now time.Time) State {
	if r.Status == Revoked {
		return Valid // it never ends: a revoked certificate stays refused
	}
	if r.Status == "" || r.NextUpdate.IsZero() {
		return Missing
	}
	left, life := r.NextUpdate.Sub(now), r.NextUpdate.Sub(r.ThisUpdate)
	switch {
	case left <= 0:
		return Expired
	case left < life/4:
		return Stale
	}
	return Valid
}

// BuildRequest writes the request about cert, which issuer must have signed. (The hash in the request only names the certificate; the answer is trusted by its
// signature, so SHA-1, which every responder takes, is used.)
func BuildRequest(cert, issuer *x509.Certificate) ([]byte, error) {
	if cert == nil || issuer == nil {
		return nil, errors.New("ocsp: a request needs the certificate and its issuer")
	}
	if err := cert.CheckSignatureFrom(issuer); err != nil {
		return nil, errors.New("ocsp: the issuer did not sign the certificate")
	}
	b, err := marshalRequest(cert, issuer)
	if err != nil || len(b) > maxRequest {
		return nil, errors.New("ocsp: the request could not be made")
	}
	return b, nil
}

// Identify checks that an answer is signed by issuer (or a responder it delegated to) and is about cert, and reads it; it does not look at its times. An answer
// that is not good or revoked (the responder does not know the certificate) is an error: it says nothing about revocation.
func Identify(resp []byte, cert, issuer *x509.Certificate) (Result, error) {
	return identifyAt(resp, cert, issuer, time.Time{})
}

// identifyAt is Identify with a clock: when now is set, a delegated responder's certificate must be valid now as well as when the answer was made, and an answer dated
// in the future is refused (the dates are the responder's own words, and a responder certificate that has ended no longer speaks).
func identifyAt(resp []byte, cert, issuer *x509.Certificate, now time.Time) (Result, error) {
	if cert == nil || issuer == nil || len(resp) == 0 || len(resp) > MaxResponse {
		return Result{}, errors.New("ocsp: no usable answer")
	}
	p, err := parseAnswer(resp, cert, issuer)
	if err != nil {
		return Result{}, errors.New("ocsp: the answer is not a valid answer about the certificate from its issuer")
	}
	if !now.IsZero() && p.single.ThisUpdate.After(now.Add(skew)) {
		return Result{}, errors.New("ocsp: the answer is dated in the future")
	}
	// The signer is the issuer, or a certificate the issuer signed that came with the answer (RFC 6960 4.2.2.2). A certificate the authority signed is not for
	// that reason a responder: it must have the OCSP signing usage, be valid when the answer was made (and now), and not be the certificate the answer is about
	// (whose key its holder has, revoked or not). Each certificate the answer brings is tried; the first that is allowed and whose signature verifies signs it.
	signer := (*x509.Certificate)(nil)
	for _, c := range append([]*x509.Certificate{issuer}, p.signers...) {
		if c != issuer {
			if c.Equal(issuer) {
				c = issuer
			} else if c.Equal(cert) || !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) || p.single.ThisUpdate.Before(c.NotBefore) || p.single.ThisUpdate.After(c.NotAfter) ||
				(!now.IsZero() && (now.Before(c.NotBefore) || now.After(c.NotAfter))) || c.CheckSignatureFrom(issuer) != nil {
				continue
			}
		}
		if p.keyID != nil {
			key, kerr := publicKeyBytes(c)
			kh, _ := hashOf(oidSHA1, key)
			if kerr != nil || !bytes.Equal(kh, p.keyID) {
				continue
			}
		}
		if p.nameID != nil && !bytes.Equal(p.nameID, c.RawSubject) {
			continue
		}
		if c.CheckSignature(p.sigAlg, p.tbs, p.sig) == nil {
			signer = c
			break
		}
	}
	if signer == nil {
		return Result{}, errors.New("ocsp: the answer is not signed by the issuer or by a certificate that may answer")
	}
	st, revokedAt, err := statusOf(p.single)
	if err != nil {
		return Result{}, err
	}
	this, next := p.single.ThisUpdate.UTC(), p.single.NextUpdate.UTC()
	out := Result{ThisUpdate: this, NextUpdate: next}
	if p.single.NextUpdate.IsZero() {
		out.NextUpdate = time.Time{}
	}
	switch st {
	case 0:
		out.Status = Good
		// a good answer must have an end the SBC can keep; a revoked one holds whatever it says (it may have none): it is not thrown away
		if next.IsZero() || !next.After(this) || next.Sub(this) > MaxLifetime {
			return Result{}, errors.New("ocsp: the answer's life is not usable")
		}
	case 1:
		out.Status, out.RevokedAt = Revoked, revokedAt.UTC()
	default:
		return Result{}, errors.New("ocsp: the responder does not know the certificate")
	}
	return out, nil
}

// Verify is Identify for an answer that has just been fetched: it must also be current.
func Verify(resp []byte, cert, issuer *x509.Certificate, now time.Time) (Result, error) {
	out, err := identifyAt(resp, cert, issuer, now)
	if err != nil {
		return Result{}, err
	}
	switch {
	case out.Status == Revoked:
		// a revoked answer is kept as it is: it is never an answer to be let go of
	case !out.NextUpdate.After(now):
		return Result{}, errors.New("ocsp: the answer has ended")
	}
	return out, nil
}

var client = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // the address is the one the configuration names, nothing else
}

// CheckURL says whether an address can be used: http or https, a host, no credentials, no fragment.
func CheckURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("ocsp: the address is not an http or https address without credentials")
	}
	return u, nil
}

// Fetch posts the request to the responder and returns what it answers.
func Fetch(ctx context.Context, address string, req []byte) ([]byte, error) {
	u, err := CheckURL(address)
	if err != nil {
		return nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(req))
	if err != nil {
		return nil, errors.New("ocsp: the request could not be made")
	}
	hr.Header.Set("Content-Type", "application/ocsp-request")
	hr.Header.Set("Accept", "application/ocsp-response")
	resp, err := client.Do(hr) //nolint:gosec // the address is the one the configuration names, checked above, with no redirect followed
	if err != nil {
		return nil, errors.New("ocsp: the responder could not be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ocsp: the responder answered %d", resp.StatusCode)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/ocsp-response" {
		return nil, errors.New("ocsp: the responder's answer is not an OCSP response")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse+1))
	if err != nil {
		return nil, errors.New("ocsp: the answer could not be read")
	}
	if len(b) > MaxResponse {
		return nil, errors.New("ocsp: the answer is too big")
	}
	return b, nil
}

// Check asks the responder at address about cert and returns the verified answer.
func Check(ctx context.Context, address string, cert, issuer *x509.Certificate, now time.Time) (Result, error) {
	req, err := BuildRequest(cert, issuer)
	if err != nil {
		return Result{}, err
	}
	b, err := Fetch(ctx, address, req)
	if err != nil {
		return Result{}, err
	}
	return Verify(b, cert, issuer, now)
}
