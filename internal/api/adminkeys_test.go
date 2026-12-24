// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
)

type fakeAdminKeys struct {
	l   spool.AdminKeys
	err error
	by  string
}

func (f *fakeAdminKeys) List() (spool.AdminKeys, error) { return f.l, nil }
func (f *fakeAdminKeys) Remove(_ context.Context, fp, by string) error {
	if f.err == nil {
		f.l.Keys, f.by = slices.DeleteFunc(f.l.Keys, func(k spool.AdminKey) bool { return k.Fingerprint == fp }), by
	}
	return f.err
}

func TestTheKeysOfOsbcadminOnThePage(t *testing.T) {
	line := sshTestKey(t)
	k, err := sshkey.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAdminKeys{l: spool.AdminKeys{Keys: []spool.AdminKey{{Fingerprint: k.Fingerprint(), Type: k.Type, Comment: "bench", Added: time.Unix(1, 0).UTC(), By: "osbcadmin"}}}}
	h := newHarnessWith(t, func(d *Deps) { d.AdminKeys = f })
	admin, vera, oscar := h.login("alice"), h.login("vera"), h.login("oscar")
	// a key of osbcadmin can be nobody else's
	for who, tok := range map[string]string{"vera": admin, "alice": admin} {
		if r := h.do("POST", "/v1/users/"+who+"/ssh-keys", tok, SSHKeyAddRequest{Key: line, Password: pw + " two"}); r.status != 409 || r.errCode(t) != "key_taken" {
			t.Errorf("%s: %d %s", who, r.status, r.body)
		}
	}
	if r := h.do("GET", "/v1/console/keys", admin, nil); r.status != 200 || !strings.Contains(string(r.body), `"added_by":"osbcadmin"`) || strings.Contains(string(r.body), "AAAA") {
		t.Errorf("%d %s", r.status, r.body)
	}
	for _, tok := range []string{vera, oscar, ""} {
		if a, b := h.do("GET", "/v1/console/keys", tok, nil), h.do("POST", "/v1/console/keys/remove", tok, AdminKeyRemoveRequest{Fingerprint: k.Fingerprint()}); a.status < 401 || b.status < 401 || len(f.l.Keys) != 1 {
			t.Errorf("%d %d", a.status, b.status)
		}
	}
	tok, _ := h.do("POST", "/v1/tokens", admin, TokenCreateRequest{Name: "robot", Role: "admin", TTLHours: 1}).json(t)["token"].(string)
	if r := h.do("POST", "/v1/console/keys/remove", tok, AdminKeyRemoveRequest{Fingerprint: k.Fingerprint()}); tok == "" || r.status != 403 {
		t.Errorf("an API token: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/console/keys/remove", admin, AdminKeyRemoveRequest{Fingerprint: "SHA256:other"}); r.status != 404 {
		t.Errorf("%d %s", r.status, r.body)
	}
	f.err = &ErrAdminKeyRefused{Why: "it is the only one"}
	if r := h.do("POST", "/v1/console/keys/remove", admin, AdminKeyRemoveRequest{Fingerprint: k.Fingerprint()}); r.status != 409 || !strings.Contains(string(r.body), "the only one") {
		t.Errorf("%d %s", r.status, r.body)
	}
	f.err = errors.New("silent")
	if r := h.do("POST", "/v1/console/keys/remove", admin, AdminKeyRemoveRequest{Fingerprint: k.Fingerprint()}); r.status != 504 {
		t.Errorf("%d %s", r.status, r.body)
	}
	f.err = nil
	if r := h.do("POST", "/v1/console/keys/remove", admin, AdminKeyRemoveRequest{Fingerprint: k.Fingerprint()}); r.status != 204 || f.by != "alice" {
		t.Errorf("%d %s", r.status, r.body)
	}
	if rec := h.records(1)[0]; rec.Action != "console.keys.remove" || rec.Target != "osbcadmin" || rec.Detail["fingerprint"] != k.Fingerprint() {
		t.Errorf("%+v", rec)
	}
	if c := h.srv.authAl.conditions(h.clk.now()); !slices.ContainsFunc(c, func(a alarm.Condition) bool {
		return strings.Contains(a.Detail, "console.keys.remove by alice on osbcadmin")
	}) {
		t.Errorf("no alarm: %+v", c)
	}
}
