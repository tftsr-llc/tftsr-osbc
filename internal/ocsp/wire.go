// SPDX-License-Identifier: AGPL-3.0-only

package ocsp

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // names a certificate in a request (RFC 6960 4.1.1); the answer is trusted by its signature, not by this hash
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"
)

// The wire forms of RFC 6960, read and written with the standard library only (the strict build vendors nothing for them).

var (
	oidSHA1        = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidBasicOCSP   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidSigECDSA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSigECDSA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidSigECDSA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidSigRSA256   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSigRSA384   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSigRSA512   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidSigEd25519  = asn1.ObjectIdentifier{1, 3, 101, 112}
)

// maxEmbedded is how many certificates an answer may bring.
const maxEmbedded = 4

type algID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type certID struct {
	HashAlgorithm algID
	NameHash      []byte
	KeyHash       []byte
	Serial        *big.Int
}

type request struct {
	Cert certID
}

type tbsRequest struct {
	RequestList []request
}

type ocspRequest struct {
	TBS tbsRequest
}

// publicKeyBytes is the key of a certificate as the bit string of its SubjectPublicKeyInfo (what the key hash of a CertID is over).
func publicKeyBytes(c *x509.Certificate) ([]byte, error) {
	var spki struct {
		Algorithm algID
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil || len(rest) != 0 {
		return nil, errors.New("the issuer's key cannot be read")
	}
	return spki.Key.RightAlign(), nil
}

func hashOf(alg asn1.ObjectIdentifier, b []byte) ([]byte, bool) {
	switch {
	case alg.Equal(oidSHA1):
		h := sha1.Sum(b) //nolint:gosec // see the import
		return h[:], true
	case alg.Equal(oidSHA256):
		h := sha256.Sum256(b)
		return h[:], true
	}
	return nil, false
}

func makeCertID(cert, issuer *x509.Certificate, alg asn1.ObjectIdentifier) (certID, error) {
	key, err := publicKeyBytes(issuer)
	if err != nil {
		return certID{}, err
	}
	nh, ok1 := hashOf(alg, issuer.RawSubject)
	kh, ok2 := hashOf(alg, key)
	if !ok1 || !ok2 {
		return certID{}, errors.New("a hash that is not known")
	}
	return certID{HashAlgorithm: algID{Algorithm: alg, Parameters: asn1.NullRawValue}, NameHash: nh, KeyHash: kh, Serial: cert.SerialNumber}, nil
}

// sameCertID says whether a CertID of an answer names cert under issuer.
func sameCertID(id certID, cert, issuer *x509.Certificate) bool {
	want, err := makeCertID(cert, issuer, id.HashAlgorithm.Algorithm)
	if err != nil || id.Serial == nil || id.Serial.Cmp(cert.SerialNumber) != 0 {
		return false
	}
	return bytes.Equal(id.NameHash, want.NameHash) && bytes.Equal(id.KeyHash, want.KeyHash)
}

type singleResponse struct {
	ID         certID
	Status     asn1.RawValue
	ThisUpdate time.Time     `asn1:"generalized"`
	NextUpdate time.Time     `asn1:"generalized,explicit,tag:0,optional"`
	Extensions asn1.RawValue `asn1:"explicit,tag:1,optional"`
}

type revokedInfo struct {
	Time   time.Time     `asn1:"generalized"`
	Reason asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type responseData struct {
	Raw        asn1.RawContent
	Version    int           `asn1:"optional,explicit,default:0,tag:0"`
	ResponderN asn1.RawValue `asn1:"optional,tag:1"`
	ResponderK asn1.RawValue `asn1:"optional,tag:2"`
	ProducedAt time.Time     `asn1:"generalized"`
	Responses  []singleResponse
}

type basicResponse struct {
	TBS    responseData
	SigAlg algID
	Sig    asn1.BitString
	Certs  []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type responseBytes struct {
	Type     asn1.ObjectIdentifier
	Response []byte
}

type ocspResponse struct {
	Status asn1.Enumerated
	Bytes  responseBytes `asn1:"explicit,tag:0,optional"`
}

func sigAlgorithm(oid asn1.ObjectIdentifier) (x509.SignatureAlgorithm, bool) {
	switch {
	case oid.Equal(oidSigECDSA256):
		return x509.ECDSAWithSHA256, true
	case oid.Equal(oidSigECDSA384):
		return x509.ECDSAWithSHA384, true
	case oid.Equal(oidSigECDSA512):
		return x509.ECDSAWithSHA512, true
	case oid.Equal(oidSigRSA256):
		return x509.SHA256WithRSA, true
	case oid.Equal(oidSigRSA384):
		return x509.SHA384WithRSA, true
	case oid.Equal(oidSigRSA512):
		return x509.SHA512WithRSA, true
	case oid.Equal(oidSigEd25519):
		return x509.PureEd25519, true
	}
	return 0, false // SHA-1 and MD5 signatures are not taken
}

// marshalRequest writes the request for one certificate (RFC 6960 4.1.1), without extensions and without a signature.
func marshalRequest(cert, issuer *x509.Certificate) ([]byte, error) {
	id, err := makeCertID(cert, issuer, oidSHA1)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(ocspRequest{TBS: tbsRequest{RequestList: []request{{Cert: id}}}})
}

// parsedAnswer is an answer about one certificate whose signature is not yet checked.
type parsedAnswer struct {
	single  singleResponse
	signers []*x509.Certificate // the certificates that came with the answer
	tbs     []byte
	sigAlg  x509.SignatureAlgorithm
	sig     []byte
	nameID  []byte // the responder's name, when it is named by name
	keyID   []byte // the responder's key hash, when it is named by key
}

// parseAnswer reads an OCSP response and finds the single answer for cert under issuer. It does not check the signature.
func parseAnswer(resp []byte, cert, issuer *x509.Certificate) (*parsedAnswer, error) {
	var outer ocspResponse
	if rest, err := asn1.Unmarshal(resp, &outer); err != nil || len(rest) != 0 {
		return nil, errors.New("the answer cannot be read")
	}
	if outer.Status != 0 || !outer.Bytes.Type.Equal(oidBasicOCSP) {
		return nil, errors.New("the responder gave no answer about the certificate")
	}
	var basic basicResponse
	if rest, err := asn1.Unmarshal(outer.Bytes.Response, &basic); err != nil || len(rest) != 0 {
		return nil, errors.New("the answer cannot be read")
	}
	alg, ok := sigAlgorithm(basic.SigAlg.Algorithm)
	if !ok {
		return nil, errors.New("the answer's signature algorithm is not taken")
	}
	// Every answer about the certificate is read, and the revoked one wins: an older "good" listed first cannot hide it.
	var found *singleResponse
	for i := range basic.TBS.Responses {
		r := &basic.TBS.Responses[i]
		if !sameCertID(r.ID, cert, issuer) {
			continue
		}
		if found == nil {
			found = r
		} else if st, _, err := statusOf(*r); err == nil && st == 1 {
			found = r
		}
	}
	if found == nil {
		return nil, errors.New("the answer is not about the certificate")
	}
	hasN, hasK := len(basic.TBS.ResponderN.Bytes) > 0, len(basic.TBS.ResponderK.Bytes) > 0
	if hasN == hasK {
		return nil, errors.New("the answer must name its responder once")
	}
	p := &parsedAnswer{single: *found, tbs: basic.TBS.Raw, sigAlg: alg, sig: basic.Sig.RightAlign()}
	if len(basic.Certs) > maxEmbedded {
		return nil, errors.New("the answer brings too many certificates")
	}
	for _, rv := range basic.Certs {
		if c, err := x509.ParseCertificate(rv.FullBytes); err == nil { // one that cannot be read is not a candidate
			p.signers = append(p.signers, c)
		}
	}
	if len(basic.TBS.ResponderN.Bytes) > 0 {
		p.nameID = basic.TBS.ResponderN.Bytes
	}
	if len(basic.TBS.ResponderK.Bytes) > 0 {
		var kh []byte
		if rest, err := asn1.Unmarshal(basic.TBS.ResponderK.Bytes, &kh); err != nil || len(rest) != 0 {
			return nil, errors.New("the responder's key hash cannot be read")
		}
		p.keyID = kh
	}
	return p, nil
}

// statusOf reads the status of a single answer: 0 good, 1 revoked (with the time), 2 unknown.
func statusOf(s singleResponse) (int, time.Time, error) {
	if s.Status.Class != asn1.ClassContextSpecific {
		return 0, time.Time{}, errors.New("the status cannot be read")
	}
	switch s.Status.Tag {
	case 0:
		return 0, time.Time{}, nil
	case 1:
		// RevokedInfo is implicit: the bytes start with the time (a reason may follow)
		var at time.Time
		if _, err := asn1.UnmarshalWithParams(s.Status.Bytes, &at, "generalized"); err != nil {
			// the signature has been checked: the answer says revoked, and only its time cannot be used
			return 1, time.Time{}, nil //nolint:nilerr // the answer is signed: it says revoked, and only the time is unusable
		}
		return 1, at, nil
	case 2:
		return 2, time.Time{}, nil
	}
	return 0, time.Time{}, errors.New("the status cannot be read")
}
