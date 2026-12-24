// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"encoding/json"
	"strings"
	"testing"
)

// The settings of the services as they stand on an SBC, with their comments: nothing in them but the passwords is looked for.
const (
	relaySettings = "[rtpengine]\nredis = 00aa11bb22cc33dd@127.0.0.1:6379/1\nredis-write = 00aa11bb22cc33dd@10.0.0.6:6379/1\nno-redis-required = true\nredis-required = false\nredis-num-threads = 4\n" +
		"redis-expires = 86400\nredis-cmd-timeout = 150\n# redis = commented-out@10.0.0.1:6379/1\n; secret = forsooth\n"
	storeSettings = "# Set the password to use to authenticate with the master and replicas.\n# Note that the master password is also used for replicas, and the password was required.\n" +
		"# requirepass foobared\n# sentinel auth-pass mymaster MySUPER--secret-0123passw0rd\nport 6379\nrequirepass valkey-secret-9\n"
	scriptSettings = "#!define WITH_TLS\n$var(token) = authentication;\nmodparam(\"siptrace\", \"auth_key\", \"captured-by-homer\") # the password is mandatory\n# secret = everywhere\nauth_password = trunk_group_one\n" +
		"token_count = 5060\napi_key = /etc/osbc/some/place\n"
)

func TestAnOrdinaryWordIsNotLookedForEverywhere(t *testing.T) {
	var k Secrets
	for _, f := range []string{relaySettings, storeSettings, scriptSettings} {
		k.AddFile([]byte(f), false)
	}
	stay := `{"answered":true,"recorded":false,"n":86400,"port":5060,"threads":4,"t":150} also required mandatory everywhere authentication trunk_group_one commented-out foobared forsooth /etc/osbc/some/place yes no on off none`
	if got, sc := scrubbed(t, &k, stay); got != stay || sc.Cut != 0 {
		t.Errorf("cut: %s", got)
	}
	if got, _ := scrubbed(t, &k, "x 00aa11bb22cc33dd valkey-secret-9 captured-by-homer y"); got != "x [removed] [removed] [removed] y" {
		t.Errorf("a password is not cut: %s", got)
	}
	// the lines themselves are cut in their place, the settings that are none are not
	got, _ := scrubbed(t, &k, relaySettings+storeSettings+scriptSettings)
	for _, gone := range []string{"00aa11", "valkey-secret", "captured-by", "trunk_group_one", "commented-out"} {
		if strings.Contains(got, gone) {
			t.Errorf("%s is there:\n%s", gone, got)
		}
	}
	for _, there := range []string{"no-redis-required = true", "redis-required = false", "redis-num-threads = 4", "redis-expires = 86400", "redis-cmd-timeout = 150"} {
		if !strings.Contains(got, there) {
			t.Errorf("%s is gone:\n%s", there, got)
		}
	}
}

// A secret that a person chose badly is known by where it stands. It cannot be looked for everywhere, but where a name says that it follows, it goes.
func TestAWeakSecretIsCutInItsPlace(t *testing.T) {
	for _, v := range []string{"true", "none", "abc", "7", "1234", "admin", "password", "on"} {
		var k Secrets
		k.AddFile([]byte(v+"\n"), true)
		if k.Weak != 1 || k.Len() != 0 {
			t.Errorf("%s: %d looked for, %d told", v, k.Len(), k.Weak)
		}
		for in, want := range map[string]string{
			"login password=" + v + " x":        "login password=[removed] x",
			`{"password":"` + v + `"}`:          `{"password":"[removed]"}`,
			"requirepass " + v:                  "requirepass [removed]",
			"redis = " + v + "@127.0.0.1:6379":  "redis = [removed]@127.0.0.1:6379",
			"the password is " + v + " today":   "the password is [removed] today",
			"INVITE sip:bob:" + v + "@h SIP":    "INVITE sip:bob:[removed]@h SIP",
			"https://bob:" + v + "@h/x":         "https://bob:[removed]@h/x",
			"nothing of true none 7 1234 is on": "nothing of true none 7 1234 is on",
		} {
			if got, _ := scrubbed(t, &k, in); got != want {
				t.Errorf("%s: %s -> %s", v, in, got)
			}
		}
	}
	// and a secret of a settings file that is short or a word is told too
	var k Secrets
	k.AddFile([]byte(`{"auth_password":"abc","priv_password":"none","token":"x1y2z3","password_set":true}`), false)
	if k.Weak != 2 || k.Len() != 1 {
		t.Errorf("%d looked for, %d told", k.Len(), k.Weak)
	}
}

// Whatever a node's secrets are, a document stays one and none of them is in it.
func TestADocumentCanAlwaysBeRead(t *testing.T) {
	var k Secrets
	k.Add([]byte("12345678"))
	k.Add([]byte(`": "x`))
	k.Add([]byte("Zq9planted"))
	in := `{"a":12345678,"b":[1,12345678.5,true,null],"c":"x","d":"say Zq9planted\nand 12345678","Zq9planted":1,"password":"\\n12345678","text":"token=a\"b,c","e":{"x":"y"},"long":"` + strings.Repeat("w ", MaxLine) + `"}`
	for _, compact := range []bool{false, true} {
		var got string
		if compact {
			var b strings.Builder
			s := NewScrubber(&b, &k)
			s.JSON = true
			_, _ = s.Write([]byte(strings.ReplaceAll(in, strings.Repeat("w ", MaxLine), "w") + "\n" + `{"answered":true}` + "\n" + in + "\n"))
			_ = s.Close()
			got = b.String()
		} else {
			b, _, err := ScrubJSON(&k, []byte(in))
			if err != nil {
				t.Fatal(err)
			}
			got = string(b)
		}
		if strings.Contains(got, "12345678") || strings.Contains(got, "Zq9planted") {
			t.Errorf("a secret is there: %.300s", got)
		}
		docs := []string{got}
		if compact {
			docs = strings.Split(strings.TrimSpace(got), "\n")
			if len(docs) != 3 || docs[1] != `{"answered":true}` {
				t.Errorf("%.300s", got)
			}
		}
		for _, d := range docs {
			if !json.Valid([]byte(d)) {
				t.Errorf("no JSON: %.300s", d)
			}
		}
	}
	if _, _, err := ScrubJSON(nil, []byte("{")); err == nil {
		t.Error("half a document was taken")
	}
}
