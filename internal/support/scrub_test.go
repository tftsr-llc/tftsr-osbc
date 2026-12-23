// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
)

func scrubbed(t *testing.T, known *Secrets, in string) (string, *Scrubber) {
	t.Helper()
	var one, many bytes.Buffer
	s := NewScrubber(&one, known)
	if _, err := s.Write([]byte(in)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	m := NewScrubber(&many, known)
	for i := range len(in) { // the same whatever the writes are
		_, _ = m.Write([]byte{in[i]})
	}
	_ = m.Close()
	if one.String() != many.String() {
		t.Errorf("another result byte by byte:\n%s\n%s", one.String(), many.String())
	}
	return one.String(), s
}

func TestWhatLooksLikeASecretIsCut(t *testing.T) {
	const s = "Zx9kQ2mW7vT4bN8rL5cY1dF6" //nolint:gosec // planted, no secret
	for _, c := range []string{
		`password=` + s, `password: ` + s, `"password": "` + s + `"`, `"password":"a \"quoted\" ` + s + `"`, `db_passwd='` + s + ` x'`, `{\"client_secret\":\"` + s + `\"}`,
		`the password is ` + s, `token=` + s + `&x=1`, `https://x/y?access_token=` + s, `X-Api-Key: ` + s, `api_key = ` + s, `modparam("siptrace", "auth_key", "` + s + `")`, `modparam("topoh", "mask_key", "` + s + `")`,
		`requirepass ` + s, `masterauth ` + s, `redis = ` + s + `@127.0.0.1:6379/5`, `ipmitool -U fence --password ` + s, `"tokens": ["` + s + `"]`,
		`Authorization: Bearer ` + s, `authorization: Basic ` + s + `==`, `"Authorization": "Bearer ` + s + `"`, `sent Bearer ` + s + ` to`,
		`Authorization: Digest username="u", realm="r", nonce="n", uri="sip:x", response="` + s + `", cnonce="` + s + `"`,
		`a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:` + s + `|2^20|1:32`, `a=crypto:1 AES_256 inline:` + s + ` x`, `k=base64:` + s, `a=key-mgmt:mikey ` + s, `SRTP master key: ` + s, `session salt = ` + s, `DTLS-SRTP key <` + s + `>`,
		`CLIENT_RANDOM 00aa ` + s, `Cookie: a=b; sid=` + s, `Set-Cookie: sid=` + s, `hvs.` + s, `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.` + s, `ghp_` + s, `$argon2id$v=19$m=65536,t=3,p=4$` + s + `$` + s, `root:$6$` + s + `$` + s + `:19000`,
		`https://user:` + s + `@example.org/`, `INVITE sip:100:` + s + `@192.0.2.1 SIP/2.0`, `snmp community: ` + s, `pair_key = ` + s,
	} {
		for _, line := range []string{c, "2026-12-23T10:00:00Z sbc-1 kamailio[12]: " + c + " end", `"message": "x ` + c} {
			got, sc := scrubbed(t, nil, line+"\nnext\n")
			if strings.Contains(got, s) || sc.Cut == 0 {
				t.Errorf("%s\n -> %s", line, got)
			}
			if !strings.HasSuffix(got, "\nnext\n") {
				t.Errorf("%s: the next line is gone: %q", line, got)
			}
		}
	}
}

func TestWhatIsNoSecretStays(t *testing.T) {
	for _, c := range []string{
		`"private_key_file": "/etc/osbc/tls/sbc.key",`, `"credentials_file": "/etc/osbc-ha/fence.cred"`, `"auth_password_file": "/etc/osbc-api/x"`, `Failed password for root from 192.0.2.7 port 22 ssh2`,
		`"must_change_password": false`, `INVITE sip:+13145551234@192.0.2.1:5060;user=phone SIP/2.0`, `From: "Jane" <sip:+13145551234@example.org>;tag=abc`, `a=rtpmap:0 PCMU/8000`, `a=fingerprint:sha-256 AB:CD`,
		`osbc-support-clean.service: Deactivated successfully.`, `https://example.org:8443/x`, `caller at 38.6270,-90.1994 +13145551234`, `"key": "ha", "severity": "major"`, `the token, which`, ``,
	} {
		if got, sc := scrubbed(t, nil, c+"\n"); got != c+"\n" || sc.Cut != 0 {
			t.Errorf("%s\n -> %s (%d)", c, got, sc.Cut)
		}
	}
}

func TestAJSONDocumentStaysOne(t *testing.T) {
	in, _ := json.MarshalIndent(map[string]any{"password": `a"b\c`, "text": `said {"token":"abcdefgh"} and`, "n": 1, "url": "https://u:pw123@h/"}, "", "  ") //nolint:gosec // planted, no secret
	got, sc := scrubbed(t, nil, string(in)+"\n")
	var out map[string]any
	if err := json.Unmarshal([]byte(got), &out); err != nil || out["password"] != Removed || sc.Cut < 3 || strings.Contains(got, "abcdefgh") || strings.Contains(got, "pw123") {
		t.Errorf("%v\n%s", err, got)
	}
}

func TestSecretsInListsOfAJSONDocumentAreCut(t *testing.T) {
	in := `{"b":[1,"x",{}, []],"tokens":["abcd",{"n":5,"key_file":"/p","deep":["efgh"]}],"password_set":true,"has_password":false,"secret":null,"a":"<&>"}`
	got, n, err := IndentJSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	var c bytes.Buffer
	if err := json.Compact(&c, got); err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	want := `{"b":[1,"x",{},[]],"tokens":["[removed]",{"n":"[removed]","key_file":"/p","deep":["[removed]"]}],"password_set":true,"has_password":false,"secret":null,"a":"<&>"}`
	if c.String() != want || n != 3 {
		t.Errorf("%d\n%s\n%s", n, c.String(), want)
	}
	if again := scrubbedText(t, string(got)); again != string(got) {
		t.Errorf("%s", again)
	}
	for _, bad := range []string{"", "x", "{", "[1", "1 2", `{"a"}`} {
		if _, _, err := IndentJSON([]byte(bad)); err == nil {
			t.Errorf("%q: taken", bad)
		}
	}
	if got := scrubbedText(t, `"secrets": 7,`); got != `"secrets": "[removed]",` {
		t.Error(got)
	}
}

func scrubbedText(t *testing.T, in string) string {
	t.Helper()
	got, _ := scrubbed(t, nil, in)
	return got
}

func TestAPrivateKeyIsCutWhateverStandsAroundIt(t *testing.T) {
	b, err := os.ReadFile("testdata/support-test.key")
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(b)[strings.Index(string(b), "-----BEGIN"):])
	body := strings.Split(key, "\n")[1:]
	check := func(name, in string) {
		t.Helper()
		got, sc := scrubbed(t, nil, "before\n"+in+"\nafter\n")
		for _, l := range body[:len(body)-1] {
			if strings.Contains(got, l) {
				t.Fatalf("%s: a line of the key is there", name)
			}
		}
		if !strings.HasPrefix(got, "before\n") || !strings.HasSuffix(got, "after\n") || sc.Cut == 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
	check("as it is", key)
	check("in a journal", "Dec 23 osbc-files[1]: "+strings.ReplaceAll(key, "\n", "\nDec 23 osbc-files[1]: "))
	one := strings.ReplaceAll(key, "\n", `\n`)
	check("in one line", `{"key": "`+one+`", "x": 1}`)
	check("two in one line", one+one)
	// no end: the lines that follow go too, and not for ever
	got, _ := scrubbed(t, nil, "-----BEGIN PRIVATE KEY-----\n"+strings.Repeat("x\n", maxKeyGap)+"after\n")
	if !strings.HasSuffix(got, "after\n") || strings.Contains(got, "x\n") {
		t.Errorf("%q", got)
	}
}

func TestTheSecretsOfThisNodeAreCutInEveryForm(t *testing.T) {
	var k Secrets
	const pw = `p&ss "wörd/1+` //nolint:gosec // planted, no secret
	k.Add([]byte(pw))
	bin := []byte{0, 1, 2, 3, 250, 251, 252, 253, 254, 255}
	k.Add(bin)
	k.Add([]byte("abc")) // too short to look for
	if k.Len() != 2 || k.Short != 1 {
		t.Fatalf("%d %d", k.Len(), k.Short)
	}
	js, _ := json.Marshal(pw)
	for _, form := range []string{pw, base64.StdEncoding.EncodeToString([]byte(pw)), base64.RawURLEncoding.EncodeToString([]byte(pw)), hex.EncodeToString([]byte(pw)), strings.ToUpper(hex.EncodeToString([]byte(pw))),
		url.QueryEscape(pw), url.PathEscape(pw), string(js[1 : len(js)-1]), hex.EncodeToString(bin), base64.StdEncoding.EncodeToString(bin)} {
		got, sc := scrubbed(t, &k, "x"+form+"y "+form+"\n")
		if strings.Contains(got, strings.TrimRight(form, "=")) || sc.Cut != 2 {
			t.Errorf("%q -> %q (%d)", form, got, sc.Cut)
		}
	}
}

func TestWhatIsSecretInAFile(t *testing.T) {
	key, err := os.ReadFile("testdata/support-test.key")
	if err != nil {
		t.Fatal(err)
	}
	cert := "-----BEGIN CERTIFICATE-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n-----END CERTIFICATE-----\n"
	var k Secrets
	k.AddFile([]byte(cert+string(key)), true)
	k.AddFile([]byte("# a comment\nhunter2-of-the-bmc\n"), true)
	k.AddFile([]byte("listen = 5060\nmodparam(\"siptrace\", \"auth_key\", \"captured-by-homer\")\nredis = 0011223344aabbcc@127.0.0.1:6379/5\nrequirepass valkey-secret-9\nport 6379\n"), false)
	k.AddFile([]byte(`{"url": "https://collector.example.org/x", "token": "logfwd-token-1", "key_file": "/etc/osbc-logfwd/client.key"}`), false)
	in := strings.Split(string(key), "\n")[10] + "\nhunter2-of-the-bmc captured-by-homer 0011223344aabbcc valkey-secret-9 logfwd-token-1\n"
	got, _ := scrubbed(t, &k, in)
	if strings.Trim(strings.ReplaceAll(got, Removed, ""), " \n") != "" {
		t.Errorf("%q", got)
	}
	in = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo= listen 5060 https://collector.example.org/x /etc/osbc-logfwd/client.key a comment port 6379\n"
	if got, _ := scrubbed(t, &k, in); got != in {
		t.Errorf("what is no secret was cut: %q", got)
	}
}

func TestAVeryLongLineIsCut(t *testing.T) {
	got, sc := scrubbed(t, nil, strings.Repeat("word ", maxLine/5)+"password=verysecretvalue\nnext\n")
	if sc.Long != 1 || !strings.HasSuffix(got, "left out]\nnext\n") || len(got) > maxLine+100 || strings.Contains(got, "verysecret") {
		t.Errorf("%d long, %d bytes, %q", sc.Long, len(got), got[max(0, len(got)-100):])
	}
}

func BenchmarkScrub(b *testing.B) {
	var k Secrets
	for i := range 300 {
		k.Add([]byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(i), byte(i >> 8), 7}, 16)))) //nolint:gosec // any bytes
	}
	line := []byte("2026-12-23T10:00:00.123456Z sbc-1 kamailio[1234]: INFO: <script>: call=abc@192.0.2.1 INVITE from 192.0.2.7:5060 to +13145551234 status=200 trunk=carrier-a\n")
	b.SetBytes(int64(len(line)))
	s := NewScrubber(&pulse{}, &k)
	for b.Loop() {
		_, _ = s.Write(line)
	}
}
