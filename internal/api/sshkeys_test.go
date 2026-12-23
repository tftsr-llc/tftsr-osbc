// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

func sshTestKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var b []byte
	for _, p := range [][]byte{[]byte("ssh-ed25519"), pub} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p))) //nolint:gosec // 32 at most
		b = append(b, p...)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(b)
}

func TestSSHKeysOfOthersAndOfOneself(t *testing.T) {
	used := map[string]time.Time{}
	h := newHarnessWith(t, func(d *Deps) { d.SSHKeyUse = func() map[string]time.Time { return used } })
	admin, vera := h.login("alice"), h.login("vera")
	const path = "/v1/users/vera/ssh-keys"
	k := sshTestKey(t)
	r := h.do("POST", path, admin, SSHKeyAddRequest{Name: "desk", Key: k + " vera@laptop"})
	if r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	fp, _ := r.json(t)["fingerprint"].(string)
	if !strings.HasPrefix(fp, "SHA256:") || strings.Contains(string(r.body), "AAAA") {
		t.Fatalf("%s", r.body)
	}
	if rec := h.records(1)[0]; rec.Action != "users.sshkeys.add" || rec.Actor != "alice" || rec.Target != "vera" || rec.Detail["fingerprint"] != fp {
		t.Errorf("the audit record: %+v", rec)
	}
	if r := h.do("POST", "/v1/users/alice/ssh-keys", admin, SSHKeyAddRequest{Key: k, Password: pw + " two"}); r.status != 409 || r.errCode(t) != "key_taken" {
		t.Errorf("the same key for a second user: %d %s", r.status, r.body)
	}
	if u := h.do("GET", "/v1/users", admin, nil).json(t); u["ssh_keys"].(map[string]any)["vera"] != 1.0 {
		t.Errorf("the count: %v", u["ssh_keys"])
	}
	// one's own: with the password
	for _, p := range []string{"", "wrong password here"} {
		if r := h.do("POST", path, vera, SSHKeyAddRequest{Key: sshTestKey(t), Password: p}); r.status != 403 || r.errCode(t) != "wrong_password" {
			t.Errorf("own key with the password %q: %d %s", p, r.status, r.body)
		}
	}
	if r := h.do("POST", path, vera, SSHKeyAddRequest{Key: sshTestKey(t), Password: pw + " two"}); r.status != 201 {
		t.Errorf("own key: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/users/alice/ssh-keys", admin, SSHKeyAddRequest{Key: sshTestKey(t)}); r.status != 403 || r.errCode(t) != "wrong_password" {
		t.Errorf("an administrator's own key without the password: %d %s", r.status, r.body)
	}
	used[fp] = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	l := h.do("GET", path, vera, nil)
	if l.status != 200 || strings.Count(string(l.body), "SHA256:") != 2 || !strings.Contains(string(l.body), `"last_use":"2026-12-01T00:00:00Z"`) {
		t.Errorf("%d %s", l.status, l.body)
	}
	// nobody else's
	if r := h.do("GET", "/v1/users/alice/ssh-keys", vera, nil); r.status != 403 {
		t.Errorf("a viewer reads the keys of an administrator: %d", r.status)
	}
	if a, b := h.do("GET", "/v1/users/alice/ssh-keys", vera, nil), h.do("GET", "/v1/users/nobody/ssh-keys", vera, nil); a.status != b.status || string(a.body) != string(b.body) {
		t.Error("the answers tell a viewer which users there are")
	}
	if r := h.do("POST", "/v1/users/alice/ssh-keys", vera, SSHKeyAddRequest{Key: sshTestKey(t), Password: pw + " two"}); r.status != 403 {
		t.Errorf("a viewer gives an administrator a key: %d", r.status)
	}
	if r := h.do("POST", path+"/remove", vera, SSHKeyRemoveRequest{Fingerprint: fp}); r.status != 403 {
		t.Errorf("removed without the password: %d", r.status)
	}
	if r := h.do("POST", path+"/remove", vera, SSHKeyRemoveRequest{Fingerprint: fp, Password: pw + " two"}); r.status != 204 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := h.do("POST", path+"/remove", admin, SSHKeyRemoveRequest{Fingerprint: fp}); r.status != 404 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if strings.Contains(h.auditText(), pw) {
		t.Error("a password is in the audit log")
	}
}

func TestAnAPITokenGivesNoSSHKey(t *testing.T) {
	h := newHarness(t)
	admin := h.login("alice")
	tok := h.do("POST", "/v1/tokens", admin, TokenCreateRequest{Name: "ci", Role: auth.RoleAdmin, TTLHours: 24}).json(t)["token"].(string)
	for _, who := range []string{"alice", "vera"} {
		if r := h.do("POST", "/v1/users/"+who+"/ssh-keys", tok, SSHKeyAddRequest{Key: sshTestKey(t), Password: pw + " two"}); r.status != 403 {
			t.Errorf("%s: %d %s", who, r.status, r.body)
		}
	}
}

func TestANewUserHasNoSSHKeyOfTheirOwnBeforeTheFirstPasswordIsChanged(t *testing.T) {
	h := newHarness(t)
	h.do("POST", "/v1/users", h.login("alice"), UserCreateRequest{Name: "newbie", Role: auth.RoleOperator, Password: "first password here"})
	tok := h.do("POST", "/v1/login", "", LoginRequest{Username: "newbie", Password: "first password here"}).json(t)["token"].(string)
	if r := h.do("POST", "/v1/users/newbie/ssh-keys", tok, SSHKeyAddRequest{Key: sshTestKey(t), Password: "first password here"}); r.status != 403 || r.errCode(t) != "password_change_required" {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestWhatIsNoPublicKeyIsRefusedAndNeverKept(t *testing.T) {
	h := newHarness(t)
	admin := h.login("alice")
	const secret = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU" //nolint:gosec // the head of an empty key file
	good := sshTestKey(t)
	for name, c := range map[string]struct{ key, label, says string }{
		"a private key":     {"-----BEGIN OPENSSH PRIVATE KEY-----\n" + secret + "\n-----END OPENSSH PRIVATE KEY-----\n", "", "this is a private key: never paste that here"},
		"a forced command":  {`command="/bin/sh" ` + good, "", ""},
		"options":           {"no-pty,environment=\"LD_PRELOAD=x\" " + good, "", ""},
		"two lines":         {good + "\n" + sshTestKey(t), "", ""},
		"a NUL":             {good + "\x00", "", ""},
		"nothing":           {"", "", ""},
		"a name with codes": {good, "a\x1b[2Jb", ""},
		"a name of options": {good, `x" command="/bin/sh`, ""},
	} {
		r := h.do("POST", "/v1/users/vera/ssh-keys", admin, SSHKeyAddRequest{Name: c.label, Key: c.key})
		if r.status != 400 || !strings.Contains(string(r.body), c.says) {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
		if strings.Contains(string(r.body), secret) || strings.Contains(h.auditText(), secret) {
			t.Errorf("%s: what was pasted came back or was recorded", name)
		}
	}
	// a hostile comment is not an error; it is never written as typed
	r := h.do("POST", "/v1/users/vera/ssh-keys", admin, SSHKeyAddRequest{Key: good + ` x" command="/bin/sh`})
	if n, _ := r.json(t)["name"].(string); r.status != 201 || strings.ContainsAny(n, "\"/=") {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestAUserOfSingleSignOnHasNoSSHKey(t *testing.T) {
	h := newHarness(t)
	if r := h.do("POST", "/v1/users/oidc:jane/ssh-keys", h.login("alice"), SSHKeyAddRequest{Key: sshTestKey(t)}); r.status != 409 || r.errCode(t) != "external_user" {
		t.Errorf("%d %s", r.status, r.body)
	}
}
