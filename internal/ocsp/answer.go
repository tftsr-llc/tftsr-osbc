// SPDX-License-Identifier: AGPL-3.0-only

package ocsp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"
)

// The statuses of an answer made by MakeAnswer.
const (
	AnswerGood    = 0
	AnswerRevoked = 1
	AnswerUnknown = 2
)

// AnswerSpec describes an answer MakeAnswer makes. The function exists for the tests of this package and of the programs that use it (and a lab responder): nothing in
// the product makes answers.
type AnswerSpec struct {
	Status                            int
	SerialNumber                      *big.Int
	ThisUpdate, NextUpdate, RevokedAt time.Time
	// Certificate is embedded in the answer when it is set (a delegated responder).
	Certificate *x509.Certificate
	// ByKey names the responder by the hash of its key instead of its name.
	ByKey bool
	// WrongIssuer makes the CertID name another issuer.
	WrongIssuer bool
	// BadRevocationTime writes the revocation time in a form a strict reader does not take.
	BadRevocationTime bool
	// AlsoRevoked adds a second answer about the same certificate, revoked (after the first).
	AlsoRevoked bool
	// Responder is ResponderName (the default), ResponderNone or ResponderBoth.
	Responder int
	// ExtraCertFirst is put before Certificate in the answer's certificates.
	ExtraCertFirst *x509.Certificate
}

// How an answer names its responder.
const (
	ResponderName = iota
	ResponderNone
	ResponderBoth
)

func mustMarshal(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func contentOf(der []byte) []byte {
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(der, &rv); err != nil {
		panic(err)
	}
	return rv.Bytes
}

// MakeAnswer makes a signed answer about the certificate with the serial of tpl, as issuer's certificate IDs name it; signer's key signs it (signer is the
// responder's certificate: the issuer itself, or a delegated responder).
func MakeAnswer(issuer, signer *x509.Certificate, tpl AnswerSpec, key crypto.Signer) ([]byte, error) {
	cert := &x509.Certificate{SerialNumber: tpl.SerialNumber}
	named := issuer
	if tpl.WrongIssuer {
		named = signer
	}
	id, err := makeCertID(cert, named, oidSHA1)
	if err != nil {
		return nil, err
	}
	single := singleResponse{ID: id, ThisUpdate: tpl.ThisUpdate.UTC(), NextUpdate: tpl.NextUpdate.UTC()}
	if tpl.NextUpdate.IsZero() {
		single.NextUpdate = time.Time{}
	}
	revokedStatus := func(bad bool) asn1.RawValue {
		body := contentOf(mustMarshal(revokedInfo{Time: tpl.RevokedAt.UTC()}))
		if bad {
			body = append([]byte{0x18, 0x13}, []byte(tpl.RevokedAt.UTC().Format("20060102150405")+".000Z")...)
		}
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: body}
	}
	switch tpl.Status {
	case AnswerGood:
		single.Status = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0}
	case AnswerRevoked:
		single.Status = revokedStatus(tpl.BadRevocationTime)
	default:
		single.Status = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2}
	}
	rd := responseData{ProducedAt: time.Now().UTC(), Responses: []singleResponse{single}}
	if tpl.AlsoRevoked {
		second := single
		second.Status = revokedStatus(false)
		rd.Responses = append(rd.Responses, second)
	}
	switch {
	case tpl.Responder == ResponderNone:
	case tpl.ByKey || tpl.Responder == ResponderBoth:
		kb, _ := publicKeyBytes(signer)
		kh, _ := hashOf(oidSHA1, kb)
		rd.ResponderK = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: mustMarshal(kh)}
		if tpl.Responder == ResponderBoth {
			rd.ResponderN = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: signer.RawSubject}
		}
	default:
		rd.ResponderN = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: signer.RawSubject}
	}
	tbs := mustMarshal(rd)
	var alg asn1.ObjectIdentifier
	if _, ok := key.Public().(*ecdsa.PublicKey); ok {
		alg = oidSigECDSA256
	} else {
		return nil, errors.New("a key the tests do not make")
	}
	h := sha256.Sum256(tbs)
	sig, err := key.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	// the response data is spliced in as it was signed (its own encoding), and the certificates after the signature
	var body []byte
	body = append(body, tbs...)
	body = append(body, mustMarshal(algID{Algorithm: alg})...)
	body = append(body, mustMarshal(asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)})...)
	if tpl.Certificate != nil {
		raw := tpl.Certificate.Raw
		if tpl.ExtraCertFirst != nil {
			raw = append(append([]byte(nil), tpl.ExtraCertFirst.Raw...), raw...)
		}
		certs := mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: raw})
		body = append(body, mustMarshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certs})...)
	}
	basicFull := mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	return mustMarshal(ocspResponse{Status: 0, Bytes: responseBytes{Type: oidBasicOCSP, Response: basicFull}}), nil
}
