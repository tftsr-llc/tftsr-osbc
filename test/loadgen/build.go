// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strconv"
	"strings"
)

// request writes a request. to and from are whole header values; routes are the route set in the order to be sent.
type request struct {
	method, ruri, via, from, to, callID string
	cseq                                int
	routes                              []string
	contact, contentType                string
	body                                []byte
}

func (q request) bytes() []byte {
	var b strings.Builder
	b.WriteString(q.method + " " + q.ruri + " SIP/2.0\r\nVia: " + q.via + "\r\nMax-Forwards: 70\r\n")
	for _, r := range q.routes {
		b.WriteString("Route: " + r + "\r\n")
	}
	b.WriteString("From: " + q.from + "\r\nTo: " + q.to + "\r\nCall-ID: " + q.callID + "\r\nCSeq: " + strconv.Itoa(q.cseq) + " " + q.method + "\r\n")
	finish(&b, q.contact, q.contentType, q.body)
	return []byte(b.String())
}

func finish(b *strings.Builder, contact, contentType string, body []byte) {
	if contact != "" {
		b.WriteString("Contact: " + contact + "\r\n")
	}
	if len(body) > 0 {
		b.WriteString("Content-Type: " + contentType + "\r\n")
	}
	b.WriteString("User-Agent: osbc-loadgen\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n")
	b.Write(body)
}

// response answers req: Via and Record-Route are echoed in order, and toTag is added to a To without one.
func response(req *message, status, toTag, contact string, body []byte) []byte {
	var b strings.Builder
	b.WriteString("SIP/2.0 " + status + "\r\n")
	for _, v := range req.all("Via") {
		b.WriteString("Via: " + v + "\r\n")
	}
	if contact != "" {
		for _, r := range req.all("Record-Route") {
			b.WriteString("Record-Route: " + r + "\r\n")
		}
	}
	to := req.get("To")
	if toTag != "" && tagOf(to) == "" {
		to += ";tag=" + toTag
	}
	b.WriteString("From: " + req.get("From") + "\r\nTo: " + to + "\r\nCall-ID: " + req.get("Call-ID") + "\r\nCSeq: " + req.get("CSeq") + "\r\n")
	finish(&b, contact, "application/sdp", body)
	return []byte(b.String())
}
