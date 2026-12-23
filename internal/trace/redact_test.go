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
		// whatever is around them, the headers that lead to the caller or to a password never show what is in them
		for _, h := range []string{"Geolocation: <https://lis.example/ZQZQ", "Authorization: Digest username=\"a\", response=\"ZQZQ", "Call-Info: <https://a.example/ZQZQ"} {
			line, _, _ := strings.Cut(strings.ReplaceAll(m, "\r", "\n"), "\n")
			if strings.Contains(strings.ToUpper(line), "ZQ") {
				continue
			}
			if out := Redact("INVITE sip:a SIP/2.0\r\n" + h + line + "\r\n\r\n"); strings.Contains(out, "ZQZQ") {
				t.Fatalf("a secret is in the text: %q", out)
			}
		}
	})
}

// What the review of 2026-12-22 got through the first version, and its neighbours. SECRET, and the coordinates, must not be in the text.
func TestNothingSecretGetsThroughAHeader(t *testing.T) {
	for _, l := range []string{
		"Authorization: Digest\tusername=\"a\",response=\"SECRET\",nonce=\"SECRET\"",
		"Authorization: SECRETTOKEN",
		"Authorization: SECRETTOKEN x",
		"Authorization: Digest response=\"SECRET\"",
		`Authorization: Digest username="a", response=SECRET , cnonce = "SECRET"`,
		"Authorization: Basic SECRET",
		`Authentication-Info: rspauth="SECRET", cnonce="SECRET", nc=00000001, qop=auth`,
		`Proxy-Authentication-Info: nextnonce="SECRET"`,
		`WWW-Authenticate: Digest realm="r", nonce="SECRET", ik="SECRET", ck="SECRET"`,
		`Proxy-Authenticate: Digest realm="r", nonce="SECRET"`,
		"Geolocation: <https://lis.example/SECRET",
		"Geolocation: https://lis.example/SECRET>",
		"Geolocation: <cid:a@b>, https://lis.example/SECRET",
		`Geolocation: <cid:a@b>;x="https://lis.example/SECRET"`,
		"Geolocation: <<https://lis.example/SECRET>>",
		"Geolocation: <held:SECRET@lis.example>",
		"Geolocation: <https://SECRET:SECRET@lis.example/x>",
		"X-Loc: <https://lis.example/SECRET>",
		"X-Loc: <https%3A%2F%2Flis.example%2FSECRET>",
		"X-Loc: <geo:38.1234,\r\n -90.4567>",
		"X-Loc: <geo:38.1234;u=5, -90.4567>",
		"X-Loc: geo%3A38.1234%2C-90.4567",
		"X-Loc: %67eo:38.1234,-90.4567",
		"X-Loc: %2567eo%253A38.1234,-90.4567",
		"Refer-To: <sip:x@y?Geolocation=%3Chttps%3A%2F%2Flis%2FSECRET%3E>",
		"Refer-To: <sip:x@y?X=SECRET>",
		"Contact: <sip:a@b>, <sips:x@y;transport=tcp?X=SECRET>",
		"P-Access-Network-Info: utran-cell-id-3gpp=SECRET",
		"P-Access-Network-Info: 3GPP-UTRAN ;utran-cell-id-3gpp=SECRET",
		"Call-Info: <https://adr.example/SECRET>;purpose=EmergencyCallData.ProviderInfo",
		"Call-Info: https://adr.example/SECRET;purpose=x",
		"From: <sip:alice:SECRET@example.net>;tag=1",
		"From: sips:alice:SECRET:SECRET@example.net",
		"From: <sip:alice:x?SECRET@example.net>",
		"Contact: <sip:a@b;x=\"y\"?X=SECRET>",
		"Contact: <sip:a@b\r\n ?X=SECRET>",
		"Contact: <sip:a@b?X=SECRET",
		"History-Info: <sip:911@x?Reason=SIP%3Bcause%3D302%3Btext%3D%22SECRET%22&X=SECRET>",
		"History-Info: <sip:911@x?Reason=SECRET>",
		"P-Last-Access-Network-Info: 3GPP; utran-cell-id-3gpp=SECRET",
		"X-Other: a;utran-cell-id-3gpp=\"SECRET 1\";b",
		"X-Geo: 38.1234,-90.4567",
		"X-Geoloc: 38.1234,-90.4567",
		"X-Loc: 38.1234,-90.4567",
		"X-Other: a;utran_cell_id=SECRET;cgi-3gpp=SECRET",
		"From: <sip:al ice:SECRET@x>",
		"From: <sip: alice:SECRET@x>",
		"From: <sip:alice:SE@CRETSECRET@x>",
		"Contact: sip:a@b ?X=SECRET",
		"X-GPS: 38.1234 -90.4567",
		"X-Position: 38.1234 -90.4567",
	} {
		out := Redact(msg([]string{"INVITE sip:a SIP/2.0", l, "Call-ID: kept"}, ""))
		mustNot(t, out, "SECRET", "38.12", "90.45")
		must(t, out, "Call-ID: kept", "INVITE sip:a SIP/2.0")
		if t.Failed() {
			t.Fatalf("in the case %q", l)
		}
	}
	for _, first := range []string{"INVITE geo:38.1234,-90.4567 SIP/2.0", "INVITE sip:a@b?Geolocation=SECRET SIP/2.0", "INVITE https://lis.example/SECRET SIP/2.0", "INVITE sip:911:SECRET@b SIP/2.0", "INVITE sip:a b?X=SECRET SIP/2.0", "INVITE sip:a>b:SECRET@c?X=SECRET SIP/2.0"} {
		mustNot(t, Redact(msg([]string{first, "Call-ID: a"}, "")), "SECRET", "38.12", "90.45")
	}
	must(t, Redact(msg([]string{"SIP/2.0 401 Unauthorized", `WWW-Authenticate: Digest realm="r", algorithm=MD5, nonce="n"`}, "")), `realm="r"`, "algorithm=MD5", "Digest")
}

func TestNothingSecretGetsThroughTheSDP(t *testing.T) {
	for _, l := range []string{
		"a=crypto:1 AES_CM_128_HMAC_SHA1_80 SECRET inline:x", "a=crypto:1 SECRET", "a=crypto:SECRET AES_CM_128_HMAC_SHA1_80 inline:x", "a=crypto:1\tAES_CM_128_HMAC_SHA1_80\tSECRET",
		"a=fmtp:96 mode=x; ISMACrypKey=SECRET", "a=fmtp:96 ISMACrypSalt=1;ISMACrypKey = (uri)SECRET", "a=x-secret:SECRET1", "a=x-password=SECRET1", "a=key-mgmt:mikey SECRET", "a=tcap:1 key-mgmt:SECRET",
		"i=geo:38.1234,-90.4567", "i=the caller is at SECRET street", "u=https://lis.example/SECRET", "e=SECRET", "p=SECRET", "a=x:geo:38.1234,-90.4567", "a=x:geo%3A38.1234", "a=x:https://lis.example/SECRET", "a=pcfg:1 a=crypto:1 AES_CM_128_HMAC_SHA1_80 SECRET",
	} {
		out := Redact(msg([]string{"INVITE sip:a SIP/2.0", "Content-Type: application/sdp"}, "v=0\r\n"+l+"\r\nm=audio 4000 RTP/SAVP 0\r\n"))
		mustNot(t, strings.ReplaceAll(out, "x-secret:", ""), "SECRET", "38.12", "90.45", "street")
		must(t, out, "m=audio 4000 RTP/SAVP 0", "v=0")
		if t.Failed() {
			t.Fatalf("in the case %q", l)
		}
	}
}

func TestWhatHelpsToFindAFaultStays(t *testing.T) {
	for l, want := range map[string]string{
		`Warning: 399 sbc "sip:a@x failed, why? no codec"`:                           `"sip:a@x failed, why? no codec"`,
		"History-Info: <sip:911@x?Reason=SIP%3Bcause%3D302>;index=1":                 "<sip:911@x?Reason=SIP;cause=302>;index=1",
		"History-Info: <sip:911@x?Privacy=none&Reason=Q.850%3Bcause%3D16>;index=1.1": "<sip:911@x?Reason=Q.850;cause=16&[removed]>;index=1.1",
		"Contact: <sip:a@192.0.2.1:5060;transport=tcp>":                              "<sip:a@192.0.2.1:5060;transport=tcp>",
		"Route: <sip:192.0.2.1:5060;lr>, <sip:sbc.example:5061;lr>":                  "<sip:192.0.2.1:5060;lr>, <sip:sbc.example:5061;lr>",
		"Content-Disposition: session":                                               "session",
		"Via: SIP/2.0/UDP [2001:db8::1]:5060;branch=z9hG4bK1;rport":                  "SIP/2.0/UDP [2001:db8::1]:5060;branch=z9hG4bK1;rport",
	} {
		must(t, Redact(msg([]string{"INVITE sip:a SIP/2.0", l}, "")), want)
	}
}
