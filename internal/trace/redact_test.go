// SPDX-License-Identifier: AGPL-3.0-only

package trace

import (
	"strings"
	"testing"
)

func msg(head []string, body string) string { return strings.Join(head, "\r\n") + "\r\n\r\n" + body }

const sdpBody = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 4000 RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\n" +
	"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:SECRETKEYa|2^20|1:32\r\n"

func mustNot(t *testing.T, out string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(strings.ToLower(out), strings.ToLower(s)) {
			t.Errorf("%q is in the text:\n%s", s, out)
		}
	}
}

func must(t *testing.T, out string, parts ...string) {
	t.Helper()
	for _, s := range parts {
		if !strings.Contains(out, s) {
			t.Errorf("%q is not in the text:\n%s", s, out)
		}
	}
}

func TestTheSDPIsKeptWithoutItsKeys(t *testing.T) {
	body := sdpBody + "A=CRYPTO:2 AEAD_AES_256_GCM INLINE:SECRETKEYb\r\nk=clear:SECRETKEYc\r\nK=base64:SECRETKEYd\r\na=key-mgmt:mikey SECRETKEYe\r\n" +
		"a=acap:1 crypto:1 AES_CM_128_HMAC_SHA1_32 inline:SECRETKEYf\r\na=acap:2 key-mgmt:mikey SECRETKEYg\r\na=ice-pwd:SECRETKEYh\r\na=sendrecv\r\n"
	out := Redact(msg([]string{"INVITE sip:911@sbc SIP/2.0", "Call-ID: a", "Content-Type: application/sdp"}, body))
	mustNot(t, out, "SECRETKEY")
	must(t, out, "INVITE sip:911@sbc SIP/2.0", "Call-ID: a", "m=audio 4000 RTP/SAVP 0", "AES_CM_128_HMAC_SHA1_80", "AEAD_AES_256_GCM", "a=sendrecv", "c=IN IP4 192.0.2.10")
}

func TestOnlyTheSDPPartOfAMultipartIsKept(t *testing.T) {
	body := "PREAMBLEx\r\n--b1\r\nContent-Type: application/sdp\r\n\r\n" + sdpBody + "\r\n--b1\r\nContent-Type: application/pidf+xml\r\nContent-ID: <x>\r\n\r\n<gml:pos>38.1 -90.2</gml:pos>\r\n--b1--\r\nEPILOGUEx"
	for _, ct := range []string{"Content-Type: multipart/mixed;boundary=b1", "c: multipart/mixed; boundary=\"b1\"", "Content-Type: multipart/mixed;\r\n boundary=b1"} {
		out := Redact(msg([]string{"INVITE sip:911@sbc SIP/2.0", ct}, body))
		mustNot(t, out, "38.1", "gml", "SECRETKEY", "PREAMBLE", "EPILOGUE")
		must(t, out, "m=audio 4000", "application/pidf+xml", "bytes, not shown")
	}
}

func TestEveryOtherBodyIsLeftOut(t *testing.T) {
	const secret = "LOCATIONx"
	for name, m := range map[string]string{
		"pidf":                     msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: application/pidf+xml"}, secret),
		"no type":                  msg([]string{"INVITE sip:a SIP/2.0"}, secret),
		"two types":                msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: application/sdp", "c: application/pidf+xml"}, secret),
		"a type that is no type":   msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: ;;;"}, secret),
		"compressed":               msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: application/sdp", "Content-Encoding: gzip"}, secret),
		"compressed, short form":   msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: application/sdp", "e: gzip"}, secret),
		"a multipart, no boundary": msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: multipart/mixed"}, "--b\r\nContent-Type: application/sdp\r\n\r\n"+secret),
		"a multipart, broken":      msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: multipart/mixed;boundary=b"}, secret),
		"an encoded part": msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: multipart/mixed;boundary=b"},
			"--b\r\nContent-Type: application/sdp\r\nContent-Transfer-Encoding: base64\r\n\r\n"+secret+"\r\n--b--"),
		"a part in a part": msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: multipart/mixed;boundary=b"},
			"--b\r\nContent-Type: multipart/mixed;boundary=c\r\n\r\n--c\r\nContent-Type: application/pidf+xml\r\n\r\n"+secret+"\r\n--c--\r\n--b--"),
		"line ends of one byte":      "INVITE sip:a SIP/2.0\nContent-Type: application/pidf+xml\n\n" + secret,
		"line ends of the other one": "INVITE sip:a SIP/2.0\rContent-Type: application/pidf+xml\r\r" + secret,
		"xml that says it is sdp":    msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: application/sdp"}, "<presence>"+secret+"</presence>"),
		"xml after the sdp":          msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: application/sdp"}, "v=0\r\n<presence>"+secret+"</presence>"),
	} {
		out := Redact(m)
		mustNot(t, out, secret)
		if !strings.Contains(out, "INVITE sip:a SIP/2.0") {
			t.Errorf("%s: the start line is gone: %s", name, out)
		}
		if t.Failed() {
			t.Fatalf("in the case %q", name)
		}
	}
}

func TestTheHeadersThatHoldASecretOrAPlaceAreCut(t *testing.T) {
	out := Redact(msg([]string{
		"REGISTER sip:sbc SIP/2.0",
		`Authorization: Digest username="alice", realm="r1", nonce="SECRETn", uri="sip:sbc", response="SECRETr", cnonce="SECRETc", algorithm=MD5`,
		"proxy-authorization : Bearer SECRETb",
		"Geolocation: <https://lis.example.net/held/SECRETu?token=SECRETt>;inserted-by=\"x\", <cid:loc1@example>",
		"Geolocation:",
		" <geo:38.123,-90.456>",
		"Geolocation: sip:SECRETs@lis.example.net",
		"P-Access-Network-Info: 3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=SECRETcell",
		"Cellular-Network-Info: 3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=SECRETcell",
		"Call-Info: <https://adr.example.net/SECRETadr>;purpose=EmergencyCallData.SubscriberInfo",
		"Call-Info: <urn:emergency:uid:callid:abc123:sbc.example.net>;purpose=emergency-CallId",
		"X-Where: <geo:38.123,-90.456>",
		"From: <sip:+13145551234@example.net>;tag=1",
	}, ""))
	mustNot(t, out, "SECRET", "38.123", "90.456")
	must(t, out, `username="alice"`, `realm="r1"`, "Bearer", "https://lis.example.net", "cid:loc1@example", "3GPP-E-UTRAN-FDD", "adr.example.net", "EmergencyCallData.SubscriberInfo",
		"urn:emergency:uid:callid:abc123:sbc.example.net", "+13145551234")
}

func TestTheTextIsSafeToShow(t *testing.T) {
	out := Redact("INVITE sip:a SIP/2.0\r\nSubject: \x1b[31m\x00\xff\r\nnot a header SECRETx\r\nTo: <sip:b>\r\n\r\n")
	mustNot(t, out, "\x1b", "\x00", "\xff", "SECRETx")
	must(t, out, "To: <sip:b>")
	for _, m := range []string{"", "\r\n\r\n", "x", "INVITE"} {
		_ = Redact(m)
	}
}

func FuzzRedact(f *testing.F) {
	f.Add(msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: multipart/mixed;boundary=b"}, "--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n--b--"))
	f.Add(msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: application/sdp"}, sdpBody))
	f.Fuzz(func(t *testing.T, m string) {
		out := Redact(m)
		for _, c := range out {
			if (c < 0x20 && c != '\n') || c == 0x7f || c == 0xfffd {
				t.Fatalf("a control character %q in the text", c)
			}
		}
	})
}
