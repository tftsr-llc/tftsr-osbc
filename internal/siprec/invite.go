// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Invite is the INVITE that opens a recording session at a recording server (RFC 7866 section 6).
type Invite struct {
	RequestURI string
	From       string
	FromTag    string
	To         string
	CallID     string
	CSeq       int
	Branch     string
	// Via is the host:port the recording server answers to; Transport is UDP, TCP or TLS.
	Via       string
	Transport string
	Contact   string
	SDP       string
	Metadata  []byte
}

// safe reports whether v can sit in a header or a request line as one token or URI: no controls, no space, no angle brackets.
func safe(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		if r <= 0x20 || r == 0x7f || r == '<' || r == '>' || r == '"' {
			return false
		}
	}
	return true
}

func boundaryFor(i Invite) string {
	h := sha256.Sum256([]byte(i.CallID + "|" + i.Branch + "|" + i.FromTag))
	return "osbc-" + hex.EncodeToString(h[:12])
}

// BuildInvite writes the INVITE: SDP with the labelled streams, and the metadata, in a multipart/mixed body.
func BuildInvite(i Invite) ([]byte, error) {
	for _, f := range []struct{ n, v string }{{"request URI", i.RequestURI}, {"from", i.From}, {"from tag", i.FromTag}, {"to", i.To}, {"call id", i.CallID},
		{"branch", i.Branch}, {"via", i.Via}, {"contact", i.Contact}} {
		if !safe(f.v) {
			return nil, fmt.Errorf("siprec: the %s is empty or has characters a header cannot carry", f.n)
		}
	}
	switch i.Transport {
	case "UDP", "TCP", "TLS":
	default:
		return nil, errors.New("siprec: the transport is UDP, TCP or TLS")
	}
	if i.CSeq < 1 {
		return nil, errors.New("siprec: the CSeq starts at 1")
	}
	if i.SDP == "" || len(i.Metadata) == 0 {
		return nil, errors.New("siprec: the INVITE needs the SDP and the metadata")
	}
	bd := boundaryFor(i)
	if strings.Contains(i.SDP, bd) || bytes.Contains(i.Metadata, []byte(bd)) {
		return nil, errors.New("siprec: a part holds the boundary")
	}
	var body bytes.Buffer
	body.WriteString("--" + bd + "\r\nContent-Type: application/sdp\r\n\r\n" + i.SDP)
	if !strings.HasSuffix(i.SDP, "\r\n") {
		body.WriteString("\r\n")
	}
	body.WriteString("--" + bd + "\r\nContent-Type: application/rs-metadata+xml\r\nContent-Disposition: recording-session\r\n\r\n")
	body.Write(i.Metadata)
	body.WriteString("\r\n--" + bd + "--\r\n")

	var m bytes.Buffer
	fmt.Fprintf(&m, "INVITE %s SIP/2.0\r\n", i.RequestURI)
	fmt.Fprintf(&m, "Via: SIP/2.0/%s %s;branch=%s\r\n", i.Transport, i.Via, i.Branch)
	m.WriteString("Max-Forwards: 70\r\n")
	fmt.Fprintf(&m, "From: <%s>;tag=%s\r\n", i.From, i.FromTag)
	fmt.Fprintf(&m, "To: <%s>\r\n", i.To)
	fmt.Fprintf(&m, "Call-ID: %s\r\n", i.CallID)
	fmt.Fprintf(&m, "CSeq: %d INVITE\r\n", i.CSeq)
	fmt.Fprintf(&m, "Contact: <%s>;+sip.src\r\n", i.Contact)
	m.WriteString("Require: siprec\r\n")
	m.WriteString("Allow: INVITE, ACK, BYE, CANCEL, OPTIONS\r\n")
	fmt.Fprintf(&m, "Content-Type: multipart/mixed;boundary=%s\r\n", bd)
	fmt.Fprintf(&m, "Content-Length: %d\r\n\r\n", body.Len())
	m.Write(body.Bytes())
	return m.Bytes(), nil
}

// Dialog is a recording session once the server has answered: what is needed to write the ACK and the BYE.
type Dialog struct {
	RequestURI string
	From       string
	FromTag    string
	To         string
	ToTag      string
	CallID     string
	Via        string
	Transport  string
	Branch     string
}

func (d Dialog) build(method string, cseq int) ([]byte, error) {
	for _, v := range []string{d.RequestURI, d.From, d.FromTag, d.To, d.ToTag, d.CallID, d.Via, d.Branch} {
		if !safe(v) {
			return nil, errors.New("siprec: the dialog has an empty or unsafe field")
		}
	}
	switch d.Transport {
	case "UDP", "TCP", "TLS":
	default:
		return nil, errors.New("siprec: the transport is UDP, TCP or TLS")
	}
	var m bytes.Buffer
	fmt.Fprintf(&m, "%s %s SIP/2.0\r\n", method, d.RequestURI)
	fmt.Fprintf(&m, "Via: SIP/2.0/%s %s;branch=%s\r\n", d.Transport, d.Via, d.Branch)
	m.WriteString("Max-Forwards: 70\r\n")
	fmt.Fprintf(&m, "From: <%s>;tag=%s\r\n", d.From, d.FromTag)
	fmt.Fprintf(&m, "To: <%s>;tag=%s\r\n", d.To, d.ToTag)
	fmt.Fprintf(&m, "Call-ID: %s\r\n", d.CallID)
	fmt.Fprintf(&m, "CSeq: %d %s\r\n", cseq, method)
	m.WriteString("Content-Length: 0\r\n\r\n")
	return m.Bytes(), nil
}

// Ack is the ACK of the 200 to the INVITE.
func (d Dialog) Ack(cseq int) ([]byte, error) { return d.build("ACK", cseq) }

// Bye ends the recording session.
func (d Dialog) Bye(cseq int) ([]byte, error) { return d.build("BYE", cseq) }
