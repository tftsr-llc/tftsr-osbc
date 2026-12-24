// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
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
		`the private key: cannot be read`, `Basic authentication is off`, `no key for the trunk: refused`, `Failed password for root from 2001:db8::7 port 22`, `srtp: no key for call`, `GET https://example.org/api/v2/write?org=a&bucket=b`,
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
	// the lines of other programs stand between those of the key: they stay, and the key goes
	mixed := "x[1]: " + strings.ReplaceAll(key, "\n", "\ny[2]: an important line 1234\nx[1]: ")
	check("mixed with others", mixed)
	if got, sc := scrubbed(t, nil, mixed+"\n"); strings.Count(got, "important line") != len(body) || sc.KeyLines != len(body)-1 {
		t.Errorf("%d of %d lines, %d dropped", strings.Count(got, "important line"), len(body), sc.KeyLines)
	}
}

// What is dropped is key text alone: what stands before it stays, and an end that a caller wrote, or that of another key, does not let the rest pass.
func TestTheTextOfAKeyIsCutAndNothingElse(t *testing.T) {
	const begin, end = "-----BEGIN PRIVATE KEY-----\n", "-----END PRIVATE KEY-----"
	long := strings.Repeat("Zz9x", 16)
	for name, c := range map[string]struct {
		in, want string
		lines    int
	}{
		"a hash behind words":       {"k[1]: " + begin + "a[1]: upgrade refused, no match: sha256: " + strings.Repeat("0a1b", 16) + "\n", "k[1]: [private key removed]\na[1]: upgrade refused, no match: sha256: [removed]\n", 1},
		"key text behind words":     {"x[1]: " + begin + "x[1]: read " + long + " of the file\n", "x[1]: [private key removed]\nx[1]: read [removed] of the file\n", 0},
		"nothing in front":          {begin + long + "\n" + end + "\nafter\n", "[private key removed]\n[removed]\n[removed]\nafter\n", 1},
		"two keys at once":          {"a[1]: " + begin + "b[2]: " + begin + "a[1]: " + long + "\na[1]: " + end + "\nb[2]: " + long + "\nb[2]: " + end + "\n", "a[1]: [private key removed]\nb[2]: [private key removed]\na[1]: [removed]\na[1]: [removed]\nb[2]: [removed]\nb[2]: [removed]\n", 2},
		"an end written by others":  {"b[2]: " + begin + "k[1]: From: <sip:" + end + "@evil>\nb[2]: " + long + "\n", "b[2]: [private key removed]\nk[1]: From: <sip:[removed]@evil>\nb[2]: [removed]\n", 1},
		"a whole key in the window": {"b[2]: " + begin + "k[1]: " + begin[:27] + long + end + " x\n", "b[2]: [private key removed]\nk[1]: [private key removed] x\n", 0},
	} {
		if got, sc := scrubbed(t, nil, c.in); got != c.want || sc.KeyLines != c.lines {
			t.Errorf("%s: %d lines\n%s\nwant\n%s", name, sc.KeyLines, got, c.want)
		}
	}
}

// A name that the gate does not let through is never looked for.
func TestEveryNameOfASecretPassesTheGate(t *testing.T) {
	for _, w := range strings.Split(secretWords, "|") {
		for _, sep := range []string{"", "_", "-"} {
			n := strings.NewReplacer("[_-]?", sep, "(?:or)?", "or", "s?", "").Replace(w)
			if !secretName.MatchString(n) {
				t.Fatalf("%s: the test does not know how to write it", n)
			}
			if got := scrubbedText(t, "a "+n+"=Zq9planted b"); got != "a "+n+"=[removed] b" {
				t.Error(got)
			}
		}
	}
}

// Whoever can write into a log line must not be able to keep the helper busy: the time grows with the length and not with its square.
func TestALongLineOfNamesTakesNoTime(t *testing.T) {
	took := func(size int) time.Duration {
		begin := time.Now()
		for _, unit := range []string{"token_id=a}", "password=[removed]}", "password=a}", "token_id=a,b=c ", "password=a,", "token_id=[removed]}"} {
			l := strings.Repeat(unit, size/len(unit)) + "\n"
			Scrub(nil, l)
			var k Secrets
			k.AddFile([]byte(l), false)
		}
		return time.Since(begin)
	}
	// Compared with itself, so that a slow machine and the race detector make no difference. Eight times the length is 8 times the time, or 64 times with the
	// square. The shortest of three counts: another program can only make it longer.
	took(2 << 10)
	short, long := time.Duration(1<<62), time.Duration(1<<62)
	for range 3 {
		short, long = min(short, took(2<<10)), min(long, took(16<<10))
		if long < 24*short {
			return
		}
	}
	t.Errorf("2 KiB: %v, 16 KiB: %v", short, long)
}

// Whoever calls the SBC can write the beginning of a key into a header: it must not hide what comes after it.
func TestTheBeginningOfAKeyDoesNotHideTheLinesAfterIt(t *testing.T) {
	var in strings.Builder
	in.WriteString("kamailio[1]: From: <sip:-----BEGIN PRIVATE KEY-----@evil>\n")
	for i := range 450 {
		fmt.Fprintf(&in, "kamailio[1]: important line %d\nkamailio[1]: done\nkamailio[1]: From: <sip:-----END PRIVATE KEY-----@evil> call %d\n", i, i)
	}
	got, sc := scrubbed(t, nil, in.String())
	if strings.Count(got, "\n") != 1+3*450 || strings.Count(got, "important line ") != 450 || strings.Count(got, " call ") != 450 || sc.KeyLines != 0 {
		t.Errorf("%d lines, %d dropped", strings.Count(got, "\n"), sc.KeyLines)
	}
}

func TestTheFormsProgramsWriteKeysAndPasswordsIn(t *testing.T) {
	const s = "Zx9kQ2mW7vT4bN8rL5cY1dF6" //nolint:gosec // planted, no secret
	const h = "00112233445566778899aabbccddeeff"
	for in, want := range map[string]string{ //nolint:gosec // planted, no secrets
		"--- AES_CM_128_HMAC_SHA1_80 key " + s + " salt d6JhsN3fGqVe5XaUo1Ti":    "--- AES_CM_128_HMAC_SHA1_80 key [removed] salt [removed]",
		"AEAD_AES_256_GCM key: " + h + h:                                         "AEAD_AES_256_GCM key: [removed]",
		"master key: " + h + ", session auth key: " + h + ", session salt: " + h: "master key: [removed], session auth key: [removed], session salt: [removed]",
		"session key: 00 11 22 33 44 55 66 77 88 99 end":                         "session key: [removed] end",
		"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline%3A" + s + "%3D%3D x":          "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline%3A[removed] x",
		"Authorization: Basic Ym9iOnB3 x":                                        "Authorization: Basic [removed] x",
		"sent Basic Ym9iOnB3MTI= x":                                              "sent Basic [removed] x",
		"initial password of admin: Hunter2 x":                                   "initial password of admin: [removed] x",
		"password for the user bob = Hunter2":                                    "password for the user bob = [removed]",
		"password: Hunter2, and rest":                                            "password: [removed], and rest",
		"password=abc,Hunter2Hunter2 x":                                          "password=[removed] x",
		"password=abc;Hunter2,user=bob":                                          "password=[removed],user=bob",
		"X-Vault-Token: hvs." + s:                                                "X-Vault-Token: [removed]",
		"secret_id: 0f0e0d0c-aaaa-bbbb":                                          "secret_id: [removed]",
		"x --admin-password Hunter2 --bind-token Hunter3 y":                      "x --admin-password [removed] --bind-token [removed] y",
		"snmp community public1 x":                                               "snmp community [removed] x",
		"auth key: 5f3a9b8c7d x":                                                 "auth key: [removed] x",
		`Post "https://hooks.example.org/services/T000/B000/XXXX": EOF`:          `Post "https://hooks.example.org/services/[removed]": EOF`,
		`Post "https://x.example/webhook/abcdefgh?wait=1": EOF`:                  `Post "https://x.example/webhook/[removed]": EOF`,
		"https://x.blob/y?a=1&sig=Hunter2%2F&b=2":                                "https://x.blob/y?a=1&sig=[removed]&b=2",
		"https://api.telegram.org/bot123456:" + s + "/sendMessage":               "https://api.telegram.org/bot[removed]/sendMessage",
	} {
		if got, _ := scrubbed(t, nil, in+"\n"); got != want+"\n" {
			t.Errorf("%s\n -> %s want %s", in, got, want)
		}
	}
}

func TestTheSecretsOfThisNodeAreCutInEveryForm(t *testing.T) {
	var k Secrets
	const pw = `p&ss "wörd/1+` //nolint:gosec // planted, no secret
	k.Add([]byte(pw))
	bin := []byte{0, 1, 2, 3, 250, 251, 252, 253, 254, 255}
	k.Add(bin)
	k.Add([]byte("abc")) // too short to look for
	for _, f := range []string{"p%26ss+%22w%c3%b6rd%2f1%2b", "p&ss%20%22w%c3%b6rd%2f1+", `p&ss \"w\u00f6rd/1+`, `p\u0026ss \"w\u00f6rd/1+`} {
		if got, _ := scrubbed(t, &k, f); got != Removed {
			t.Errorf("%s: %s", f, got)
		}
	}
	var smile Secrets
	smile.Add([]byte("smile \U0001F600 now"))
	if got, _ := scrubbed(t, &smile, `smile \ud83d\ude00 now`); got != Removed {
		t.Error(got)
	}
	if k.Len() != 2 || k.Weak != 1 {
		t.Fatalf("%d %d", k.Len(), k.Weak)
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
	raw := []byte{'\n', 1, 2, 3, 0, 200, 201, 202, ' '} // a key of bytes: white space at its ends is part of it
	k.AddFile(raw, true)
	if got, _ := scrubbed(t, &k, base64.StdEncoding.EncodeToString(raw)); got != Removed {
		t.Errorf("%q", got)
	}
	k.AddAddress("https://user@hooks.example.org/x/services/Zq9planted?room=Zq8planted")
	k.AddFile([]byte("db_password = abcd,Zq7planted\n"), false)
	if got, _ := scrubbed(t, &k, "password=abcd,Zq7plantedMore x"); strings.Contains(got, "More") {
		t.Errorf("the rest of a longer value stays: %q", got)
	}
	if got, _ := scrubbed(t, &k, "404 for /x/services/Zq9planted, room Zq8planted, Zq9planted, services, abcd,Zq7planted"); got != "404 for [removed], room [removed], [removed], services, [removed]" {
		t.Errorf("%q", got)
	}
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

// One of 64 secrets in base64 begins with a slash: only what is the path of a file is one.
func TestASecretThatBeginsWithASlashIsCut(t *testing.T) {
	there := func(p string) bool { return p == "/etc/osbc-x/y.key" || p == "/run/x/y" }
	for _, c := range []struct {
		in     string
		exists func(string) bool
		len    int
	}{
		{`password = "/Kq83hdZpw92LmQ4tR7v"`, nil, 1}, {`mask_key = /Kq83hdZpw92LmQ4tR7v`, nil, 1}, {`{"auth_password":"/Kq83hdZ/pw92LmQ4tR7v="}`, nil, 1},
		{`password = "/Kq83hdZpw92LmQ4tR7v"`, there, 1}, {`mask_key = "/etc/Zpw92LmQ4tR7v"`, there, 1}, {`mask_key = /etc/Zpw92LmQ4tR7v`, there, 1}, {`mask_key = "/etcZpw92LmQ4tR7v"`, nil, 1},
		{`private_key = "/etc/osbc-x/y.key"`, there, 0}, {`private_key = /run/x/y`, there, 0}, {`private_key = "/etc/osbc-x/y.key"`, nil, 0}, {`private_key = /run/x/y`, nil, 0},
		{`auth_password_file = "/etc/none/such"`, there, 0},
	} {
		k := Secrets{Exists: c.exists}
		k.AddFile([]byte(c.in+"\n"), false)
		if k.Len() != c.len || k.Weak != 0 {
			t.Errorf("%s: %d looked for, %d weak", c.in, k.Len(), k.Weak)
		}
		_, v, _ := strings.Cut(c.in, "/")
		v = "a line with /" + strings.TrimRight(v, `"}`)
		if got, _ := scrubbed(t, &k, v); strings.Contains(got, Removed) != (c.len == 1) || c.len == 0 && got != v {
			t.Errorf("%s: %s", c.in, got)
		}
	}
}

func TestAVeryLongLineIsCut(t *testing.T) {
	got, sc := scrubbed(t, nil, strings.Repeat("word ", MaxLine/5)+"password=verysecretvalue\nnext\n")
	if sc.Long != 1 || !strings.HasSuffix(got, "left out]\nnext\n") || len(got) > MaxLine+100 || strings.Contains(got, "verysecret") {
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
