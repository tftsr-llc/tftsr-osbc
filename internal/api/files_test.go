// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
)

type fakeHelper struct {
	got []filesweb.Request
	res filesweb.Result
	err error
}

func (f *fakeHelper) Do(r filesweb.Request) (filesweb.Result, error) {
	f.got = append(f.got, r)
	return f.res, f.err
}

func filesHarness(t *testing.T) (*harness, *fakeHelper) {
	t.Helper()
	f := &fakeHelper{res: filesweb.Result{OK: true}}
	return newHarnessWith(t, func(d *Deps) {
		d.Files = f
		d.HostInterfaces = func() ([]HostInterface, error) {
			return []HostInterface{{Name: "eth0", Kind: "ethernet", MAC: "02:00:00:00:00:01", Up: true, Addresses: []string{"192.0.2.10/24"}}}, nil
		}
	}), f
}

func TestOnlyAnAdministratorReachesTheFileRoutes(t *testing.T) {
	h, f := filesHarness(t)
	body := map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("x"))}
	for _, rt := range []struct {
		m, p string
		b    any
	}{{"GET", "/v1/files", nil}, {"PUT", "/v1/files/tls/a.pem", body}, {"DELETE", "/v1/files/tls/a.pem", nil}, {"GET", "/v1/host/bmc-guid", nil}} {
		for _, who := range []string{"oscar", "vera", "ada"} {
			if r := h.do(rt.m, rt.p, h.login(who), rt.b); r.status != 403 {
				t.Errorf("%s %s as %s: %d", rt.m, rt.p, who, r.status)
			}
		}
		if r := h.do(rt.m, rt.p, "", rt.b); r.status != 401 {
			t.Errorf("%s %s without a token: %d", rt.m, rt.p, r.status)
		}
	}
	if len(f.got) != 0 {
		t.Errorf("the helper was asked by someone who may not: %v", f.got)
	}
}

func TestFilesAreNotAvailableWithoutTheHelper(t *testing.T) {
	h := newHarness(t)
	if r := h.do("GET", "/v1/files", h.login("alice"), nil); r.status != 404 || r.errCode(t) != "not_available" {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestListGivesWhatTheHelperSays(t *testing.T) {
	h, f := filesHarness(t)
	end := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	f.res = filesweb.Result{OK: true, Files: []filesweb.FileInfo{{Area: "tls", Name: "sbc.pem", Kind: "certificate", NotAfter: &end, Subject: "sbc"}}}
	r := h.do("GET", "/v1/files", h.login("alice"), nil)
	if r.status != 200 || !strings.Contains(string(r.body), `"not_after":"2027-03-01T00:00:00Z"`) || f.got[0].Op != filesweb.OpList {
		t.Errorf("%d %s %v", r.status, r.body, f.got)
	}
}

func TestPutSendsTheContentAndAuditsOnlyAHash(t *testing.T) {
	h, f := filesHarness(t)
	pem := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	r := h.do("PUT", "/v1/files/tls/sbc.pem", h.login("alice"), map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(pem))})
	if r.status != 204 && r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	g := f.got[0]
	if g.Op != filesweb.OpPut || g.Area != "tls" || g.Name != "sbc.pem" || string(g.Content) != pem {
		t.Errorf("%+v", g)
	}
	a := h.auditText()
	if !strings.Contains(a, "filestore.put") || strings.Contains(a, "AAAA") || strings.Contains(a, base64.StdEncoding.EncodeToString([]byte(pem))) {
		t.Errorf("the audit log: %s", a)
	}
}

func TestPutAnswersWhatWentWrong(t *testing.T) {
	h, f := filesHarness(t)
	tok := h.login("alice")
	ok := map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("x"))}
	f.res = filesweb.Result{OK: false, Error: "the private key is encrypted"}
	if r := h.do("PUT", "/v1/files/tls/a.key", tok, ok); r.status != 422 || !strings.Contains(string(r.body), "encrypted") {
		t.Errorf("rejected: %d %s", r.status, r.body)
	}
	f.res, f.err = filesweb.Result{}, filesweb.ErrNoAnswer
	if r := h.do("PUT", "/v1/files/tls/a.pem", tok, ok); r.status != 503 {
		t.Errorf("no answer: %d", r.status)
	}
	f.err = filesweb.ErrBusy
	if r := h.do("PUT", "/v1/files/tls/a.pem", tok, ok); r.status != 409 {
		t.Errorf("busy: %d", r.status)
	}
	f.err = errors.New("disk")
	if r := h.do("PUT", "/v1/files/tls/a.pem", tok, ok); r.status != 500 || strings.Contains(string(r.body), "disk") {
		t.Errorf("failed: %d %s", r.status, r.body)
	}
	if r := h.do("PUT", "/v1/files/tls/a.pem", tok, map[string]any{"content": "!!!notbase64"}); r.status != 400 {
		t.Errorf("not base64: %d", r.status)
	}
	if r := h.do("PUT", "/v1/files/etc/a.pem", tok, ok); r.status != 400 {
		t.Errorf("area: %d", r.status)
	}
}

func TestDeleteAsksTheHelperAndRefusesAFileInUse(t *testing.T) {
	h, f := filesHarness(t)
	tok := h.login("alice")
	if r := h.do("DELETE", "/v1/files/tls/old.pem", tok, nil); r.status != 204 && r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if g := f.got[len(f.got)-1]; g.Op != filesweb.OpDelete || g.Name != "old.pem" {
		t.Errorf("%+v", g)
	}
	h.srv.deps.FileInUse = func(p string) bool { return p == "/etc/osbc/tls/sbc.pem" }
	n := len(f.got)
	if r := h.do("DELETE", "/v1/files/tls/sbc.pem", tok, nil); r.status != 409 || r.errCode(t) != "in_use" || len(f.got) != n {
		t.Errorf("a file the configuration names: %d %s", r.status, r.body)
	}
}

func TestBMCGUIDOfThisNode(t *testing.T) {
	h, f := filesHarness(t)
	f.res = filesweb.Result{OK: true, GUID: "6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab"}
	r := h.do("GET", "/v1/host/bmc-guid", h.login("alice"), nil)
	if r.status != 200 || r.json(t)["guid"] != f.res.GUID {
		t.Errorf("%d %s", r.status, r.body)
	}
	f.res = filesweb.Result{OK: false, Error: "this host has no BMC that answers"}
	if r := h.do("GET", "/v1/host/bmc-guid", h.login("alice"), nil); r.status != 422 || !strings.Contains(string(r.body), "no BMC") {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestHostInterfacesForThoseWhoEditTheConfiguration(t *testing.T) {
	h, _ := filesHarness(t)
	for who, want := range map[string]int{"vera": 200, "oscar": 200, "ada": 403} {
		if r := h.do("GET", "/v1/host/interfaces", h.login(who), nil); r.status != want {
			t.Errorf("%s: %d", who, r.status)
		}
	}
	r := h.do("GET", "/v1/host/interfaces", h.login("alice"), nil)
	if !strings.Contains(string(r.body), `"eth0"`) || !strings.Contains(string(r.body), "192.0.2.10/24") {
		t.Errorf("%s", r.body)
	}
}
