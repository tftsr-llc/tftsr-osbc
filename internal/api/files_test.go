// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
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
	}{{"GET", "/v1/files", nil}, {"PUT", "/v1/files/tls/a.pem", body}, {"DELETE", "/v1/files/tls/a.pem", nil}, {"GET", "/v1/host/bmc-guid", nil}, {"GET", "/v1/host/system-uuid", nil}, {"PUT", "/v1/files/capture/ops.secret", body}, {"DELETE", "/v1/files/capture/ops.secret", nil}} {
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
	h.do("PUT", "/v1/files/ha/fence.cred", h.login("alice"), map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("hunter2hunter2"))})
	a := h.auditText()
	sum := sha256.Sum256([]byte("hunter2hunter2"))
	if strings.Contains(a, hex.EncodeToString(sum[:])) {
		t.Error("a hash of a credential is in the audit log: a password that is guessed can be checked against it")
	}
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

func channelsHarness(t *testing.T, existing string) (*harness, *fakeHelper, string) {
	t.Helper()
	dir := t.TempDir()
	path := dir + "/alarms.json"
	if existing != "" {
		if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(dir+"/otel.token", []byte("t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeHelper{res: filesweb.Result{OK: true}}
	h := newHarnessWith(t, func(d *Deps) {
		d.Files = f
		d.ChannelsFile = path
		d.ChannelsDir = dir
	})
	return h, f, dir
}

func TestChannelsAreReadAndOnlyAnAdministratorReachesThem(t *testing.T) {
	h, f, _ := channelsHarness(t, `{"channels":[{"name":"g","type":"syslog","addr":"logs.example.org:6514"}]}`)
	r := h.do("GET", "/v1/channels", h.login("alice"), nil)
	if r.status != 200 || !strings.Contains(string(r.body), `"logs.example.org:6514"`) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	for _, rt := range [][2]string{{"GET", "/v1/channels"}, {"PUT", "/v1/channels"}, {"POST", "/v1/channels/restart"}} {
		for _, who := range []string{"oscar", "vera", "ada"} {
			if r := h.do(rt[0], rt[1], h.login(who), map[string]any{"channels": []any{}}); r.status != 403 {
				t.Errorf("%s %s as %s: %d", rt[0], rt[1], who, r.status)
			}
		}
	}
	if len(f.got) != 0 {
		t.Errorf("%v", f.got)
	}
}

func TestChannelsOfAHostWithoutAFileAreEmpty(t *testing.T) {
	h, _, _ := channelsHarness(t, "")
	r := h.do("GET", "/v1/channels", h.login("alice"), nil)
	if r.status != 200 || !strings.Contains(string(r.body), `"channels":[]`) {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestPutChannelsChecksBuildsAndHandsTheDocumentToTheHelper(t *testing.T) {
	h, f, dir := channelsHarness(t, "")
	tok := h.login("alice")
	doc := map[string]any{"channels": []any{map[string]any{"name": "grafana", "type": "otlp", "url": "https://otel.example.org:4318", "bearer_file": dir + "/otel.token", "metrics_every_seconds": 60}}}
	if r := h.do("PUT", "/v1/channels", tok, doc); r.status != 204 && r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	g := f.got[0]
	if g.Op != filesweb.OpPutChannels || !strings.Contains(string(g.Content), `"grafana"`) {
		t.Errorf("%+v", g)
	}
	if !strings.Contains(h.auditText(), "channels.put") {
		t.Error("not audited")
	}
	n := len(f.got)
	bad := map[string]any{"channels": []any{map[string]any{"name": "x", "type": "otlp", "url": "http://plain.example.org", "bearer_file": dir + "/otel.token"}}}
	if r := h.do("PUT", "/v1/channels", tok, bad); r.status != 422 || len(f.got) != n {
		t.Errorf("plain http: %d %s (helper asked: %d)", r.status, r.body, len(f.got)-n)
	}
	outside := map[string]any{"channels": []any{map[string]any{"name": "x", "type": "otlp", "url": "https://o.example.org", "bearer_file": "/etc/shadow"}}}
	if r := h.do("PUT", "/v1/channels", tok, outside); r.status != 422 || len(f.got) != n {
		t.Errorf("outside: %d", r.status)
	}
	missing := map[string]any{"channels": []any{map[string]any{"name": "x", "type": "otlp", "url": "https://o.example.org", "bearer_file": dir + "/absent.token"}}}
	if r := h.do("PUT", "/v1/channels", tok, missing); r.status != 422 || len(f.got) != n {
		t.Errorf("missing file: %d", r.status)
	}
}

func TestRestartAsksTheHelper(t *testing.T) {
	h, f, _ := channelsHarness(t, "")
	if r := h.do("POST", "/v1/channels/restart", h.login("alice"), nil); r.status != 204 && r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if f.got[0].Op != filesweb.OpRestartAPI || !strings.Contains(h.auditText(), "channels.restart") {
		t.Errorf("%+v", f.got)
	}
}

func TestAFileNameThatIsNotOneIsRefusedBeforeTheHelperIsAsked(t *testing.T) {
	h, f := filesHarness(t)
	tok := h.login("alice")
	ok := map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("x"))}
	for _, p := range []string{"/v1/files/tls/a.sh", "/v1/files/ha/key", "/v1/files/tls/%2e%2e%2fa.pem"} {
		if r := h.do("PUT", p, tok, ok); r.status != 400 {
			t.Errorf("%s: %d", p, r.status)
		}
		if r := h.do("DELETE", p, tok, nil); r.status != 400 {
			t.Errorf("delete %s: %d", p, r.status)
		}
	}
	if len(f.got) != 0 {
		t.Errorf("the helper was asked: %v", f.got)
	}
}

func TestSystemUUIDOfThisNode(t *testing.T) {
	h, f := filesHarness(t)
	f.res = filesweb.Result{OK: true, UUID: "4c4c4544-0042-3510-8052-b9c04f4d3033"}
	r := h.do("GET", "/v1/host/system-uuid", h.login("alice"), nil)
	if r.status != 200 || r.json(t)["uuid"] != f.res.UUID {
		t.Errorf("%d %s", r.status, r.body)
	}
	if g := f.got[len(f.got)-1]; g.Op != filesweb.OpSystemUUID {
		t.Errorf("%+v", g)
	}
	f.res = filesweb.Result{OK: false, Error: "this host does not show a system UUID"}
	if r := h.do("GET", "/v1/host/system-uuid", h.login("alice"), nil); r.status != 422 || !strings.Contains(string(r.body), "system UUID") {
		t.Errorf("%d %s", r.status, r.body)
	}
	// an answer that is not a canonical UUID is not passed on
	f.res = filesweb.Result{OK: true, UUID: "<script>"}
	if r := h.do("GET", "/v1/host/system-uuid", h.login("alice"), nil); r.status == 200 {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestCaptureAreaPutAndDelete(t *testing.T) {
	h, f := filesHarness(t)
	tok := h.login("alice")
	secret := "hunter2-never-logged"
	body := map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(secret))}
	if r := h.do("PUT", "/v1/files/capture/ops.secret", tok, body); r.status != 204 && r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if g := f.got[len(f.got)-1]; g.Op != filesweb.OpPut || g.Area != filesweb.AreaCapture || g.Name != "ops.secret" || string(g.Content) != secret {
		t.Errorf("%+v", g)
	}
	for _, bad := range []string{"ops.cred", "ops", ".secret", "a%2Fb.secret"} {
		if r := h.do("PUT", "/v1/files/capture/"+bad, tok, body); r.status != 400 && r.status != 404 {
			t.Errorf("%s: %d", bad, r.status)
		}
	}
	// nothing of the content in the audit trail
	if ev := h.auditText(); strings.Contains(ev, secret) || strings.Contains(ev, base64.StdEncoding.EncodeToString([]byte(secret))) {
		t.Errorf("the secret is in the audit trail")
	}
	h.srv.deps.FileInUse = func(p string) bool { return p == "/etc/osbc-capture/ops.secret" }
	n := len(f.got)
	if r := h.do("DELETE", "/v1/files/capture/ops.secret", tok, nil); r.status != 409 || r.errCode(t) != "in_use" || len(f.got) != n {
		t.Errorf("a file a feed names: %d %s", r.status, r.body)
	}
	if r := h.do("DELETE", "/v1/files/capture/other.secret", tok, nil); r.status != 204 && r.status != 200 {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestHACAFileIsAuditedWithAHashButACredentialIsNot(t *testing.T) {
	h, f := filesHarness(t)
	pem := "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
	if r := h.do("PUT", "/v1/files/ha/redfish-ca.pem", h.login("alice"), map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(pem))}); r.status != 204 && r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if g := f.got[len(f.got)-1]; g.Area != "ha" || g.Name != "redfish-ca.pem" {
		t.Errorf("%+v", g)
	}
	sum := sha256.Sum256([]byte(pem))
	if !strings.Contains(h.auditText(), hex.EncodeToString(sum[:])) {
		t.Error("the hash of a CA certificate says which one was put")
	}
}

func TestAHashOfAFileTheHelperRefusedIsNotKept(t *testing.T) {
	h, f := filesHarness(t)
	f.res = filesweb.Result{OK: false, Error: "the file holds no PEM certificate"}
	h.do("PUT", "/v1/files/sso/client.pem", h.login("alice"), map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("a-client-secret"))})
	sum := sha256.Sum256([]byte("a-client-secret"))
	if strings.Contains(h.auditText(), hex.EncodeToString(sum[:])) {
		t.Error("the hash of what was refused (it may be a password) is in the audit log")
	}
}

func TestSSOAreaPutAndDelete(t *testing.T) {
	h, f := filesHarness(t)
	tok := h.login("alice")
	body := map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("pw"))}
	if r := h.do("PUT", "/v1/files/sso/ldap-bind-password", tok, body); r.status != 204 && r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if g := f.got[len(f.got)-1]; g.Area != filesweb.AreaSSO || g.Name != "ldap-bind-password" {
		t.Errorf("%+v", g)
	}
	h.srv.deps.FileInUse = func(p string) bool { return p == "/etc/osbc-api/sso/ldap-bind-password" }
	if r := h.do("DELETE", "/v1/files/sso/ldap-bind-password", tok, nil); r.status != 409 {
		t.Errorf("%d %s", r.status, r.body)
	}
}

// ---- the GUID of the peer's BMC over the network

func netHarness(t *testing.T) (*harness, *fakeHelper) {
	t.Helper()
	f := &fakeHelper{res: filesweb.Result{OK: true, GUID: "6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab"}}
	return newHarnessWith(t, func(d *Deps) { d.FilesNet = f }), f
}

func netBody() map[string]any {
	return map[string]any{"address": "192.0.2.50", "user": "fence", "credentials_file": "/etc/osbc-ha/bmc.cred", "cipher_suite": 3} //nolint:gosec // a path, not a credential
}

func TestBMCGUIDOverTheNetworkAsksTheNetworkHelperAndAuditsNoSecret(t *testing.T) {
	h, f := netHarness(t)
	r := h.do("POST", "/v1/host/bmc-guid-network", h.login("alice"), netBody())
	if r.status != 200 || r.json(t)["guid"] != "6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab" {
		t.Fatalf("%d %s", r.status, r.body)
	}
	g := f.got[0]
	if g.Op != filesweb.OpGUIDNet || g.Address != "192.0.2.50" || g.User != "fence" || g.Name != "bmc.cred" || g.Cipher != 3 || g.Area != filesweb.AreaHA || len(g.Content) != 0 {
		t.Errorf("%+v", g)
	}
	a := h.auditText()
	if !strings.Contains(a, "hostinfo.bmcguidnet") || !strings.Contains(a, "192.0.2.50") || !strings.Contains(a, "bmc.cred") {
		t.Errorf("not audited: %s", a)
	}
	if strings.Contains(strings.ToLower(a), "password") || strings.Contains(a, "6d1c2b9a") {
		t.Errorf("the audit record holds more than it should: %s", a)
	}
}

func TestBMCGUIDOverTheNetworkOnlyForAnAdministratorAndNeedsTheHelper(t *testing.T) {
	h, f := netHarness(t)
	for _, who := range []string{"oscar", "vera", "ada"} {
		if r := h.do("POST", "/v1/host/bmc-guid-network", h.login(who), netBody()); r.status != 403 {
			t.Errorf("%s: %d", who, r.status)
		}
	}
	if r := h.do("POST", "/v1/host/bmc-guid-network", "", netBody()); r.status != 401 {
		t.Errorf("%d", r.status)
	}
	if len(f.got) != 0 {
		t.Error("the helper was asked")
	}
	h2 := newHarness(t)
	if r := h2.do("POST", "/v1/host/bmc-guid-network", h2.login("alice"), netBody()); r.status != 404 || r.errCode(t) != "not_available" {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestBMCGUIDOverTheNetworkRefusesBadInputBeforeTheHelper(t *testing.T) {
	for name, mut := range map[string]func(map[string]any){
		"no address":     func(b map[string]any) { delete(b, "address") },
		"name":           func(b map[string]any) { b["address"] = "bmc.example.com" },
		"option":         func(b map[string]any) { b["address"] = "-oFoo=1" },
		"loopback":       func(b map[string]any) { b["address"] = "127.0.0.1" },
		"zone":           func(b map[string]any) { b["address"] = "fe80::1%eth0" },
		"no user":        func(b map[string]any) { delete(b, "user") },
		"user dash":      func(b map[string]any) { b["user"] = "-Ex" },
		"user long":      func(b map[string]any) { b["user"] = strings.Repeat("a", 17) },
		"cipher":         func(b map[string]any) { b["cipher_suite"] = 8 },
		"file elsewhere": func(b map[string]any) { b["credentials_file"] = "/etc/passwd" },
		"file dotdot":    func(b map[string]any) { b["credentials_file"] = "/etc/osbc-ha/../shadow" },
		"file subdir":    func(b map[string]any) { b["credentials_file"] = "/etc/osbc-ha/a/b.cred" },
		"file key":       func(b map[string]any) { b["credentials_file"] = "/etc/osbc-ha/ha.key" },
		"file pem":       func(b map[string]any) { b["credentials_file"] = "/etc/osbc-ha/ca.pem" },
		"file empty":     func(b map[string]any) { b["credentials_file"] = "" },
		"file relative":  func(b map[string]any) { b["credentials_file"] = "bmc.cred" },
	} {
		h, f := netHarness(t)
		b := netBody()
		mut(b)
		if r := h.do("POST", "/v1/host/bmc-guid-network", h.login("alice"), b); r.status != 400 || len(f.got) != 0 {
			t.Errorf("%s: %d %s %d", name, r.status, r.body, len(f.got))
		}
	}
}

func TestBMCGUIDOverTheNetworkSaysWhatTheHelperRefused(t *testing.T) {
	h, f := netHarness(t)
	f.res = filesweb.Result{OK: false, Error: "that credential file has not been uploaded to the HA folder: upload it first"}
	if r := h.do("POST", "/v1/host/bmc-guid-network", h.login("alice"), netBody()); r.status != 422 || !strings.Contains(string(r.body), "not been uploaded") {
		t.Errorf("%d %s", r.status, r.body)
	}
	f.res = filesweb.Result{OK: true, GUID: "not a guid"}
	if r := h.do("POST", "/v1/host/bmc-guid-network", h.login("alice"), netBody()); r.status != 500 {
		t.Errorf("an answer that is not a GUID is shown: %d %s", r.status, r.body)
	}
}

func TestBMCGUIDOverTheNetworkCipherDefaultsTo17(t *testing.T) {
	h, f := netHarness(t)
	b := netBody()
	delete(b, "cipher_suite")
	if r := h.do("POST", "/v1/host/bmc-guid-network", h.login("alice"), b); r.status != 200 || f.got[0].Cipher != 0 {
		t.Errorf("%d %+v", r.status, f.got)
	}
}

func TestTheFilesOfTheServiceItselfAreRefusedWithAReason(t *testing.T) {
	h, f := filesHarness(t)
	tok := h.login("alice")
	body := map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("x"))}
	for _, n := range []string{"osbc-api.conf", "api.key", "api.crt", "API.crt"} {
		for _, m := range []string{"PUT", "DELETE"} {
			var b any
			if m == "PUT" {
				b = body
			}
			if r := h.do(m, "/v1/files/channels/"+n, tok, b); r.status != 400 || !strings.Contains(string(r.body), "in the console") {
				t.Errorf("%s %s: %d %s", m, n, r.status, r.body)
			}
		}
	}
	if len(f.got) != 0 {
		t.Errorf("the helper was asked: %v", f.got)
	}
}

// A file that waits for the other one of its pair is not in place, and the answer and the audit log say so.
func TestAPutThatWaitsForItsPairSaysSo(t *testing.T) {
	h, f := filesHarness(t)
	f.res = filesweb.Result{OK: true, Held: true, WaitsFor: []string{"s.key"}}
	body := map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("x"))}
	r := h.do("PUT", "/v1/files/tls/s.crt", h.login("alice"), body)
	if r.status != 200 || r.json(t)["waiting"] != true || !strings.Contains(string(r.body), "s.key") || !strings.Contains(h.auditText(), "waits_for") {
		t.Errorf("%d %s", r.status, r.body)
	}
}

// A restart with channels the service does not start with would take the web interface and the API away until somebody comes to the host.
func TestARestartIsRefusedWhenTheServiceWouldNotStartWithItsChannels(t *testing.T) {
	const good = `{"channels":[{"name":"g","type":"otlp","url":"https://o.example.org","bearer_file":"DIR/otel.token"}]}`
	const secret = "hunter2-not-in-an-answer"
	for name, c := range map[string]struct {
		doc       string
		spoil     func(dir string) error
		collector bool
		want      string // "" is a restart
	}{
		"good":             {doc: good},
		"no channels file": {},
		"a file outside the area": {doc: `{"channels":[{"name":"g","type":"otlp","url":"https://o.example.org","bearer_file":"DIR/sub/otel.token"}]}`, spoil: func(d string) error {
			if err := os.Mkdir(d+"/sub", 0o700); err != nil {
				return err
			}
			return os.WriteFile(d+"/sub/otel.token", []byte("t"), 0o600)
		}},
		"a token that is gone":             {doc: good, spoil: func(d string) error { return os.Remove(d + "/otel.token") }, want: `channel "g"`},
		"a file that is no document":       {doc: `{"channels":[`, want: "channels file"},
		"a token others can read":          {doc: good, spoil: func(d string) error { return os.WriteFile(d+"/otel.token", []byte(secret+"\n"+secret), 0o600) }, want: `channel "g"`},
		"the collector's name":             {doc: strings.Replace(good, `"g"`, `"syslog"`, 1), collector: true, want: "syslog"},
		"the same name with no collector":  {doc: strings.Replace(good, `"g"`, `"syslog"`, 1)},
		"an SNMP state that is damaged":    {doc: `{"channels":[{"name":"n","type":"snmpv3","addr":"192.0.2.9:162","user":"u","auth":"sha256","auth_password_file":"DIR/p","priv":"aes128","priv_password_file":"DIR/p2"}]}`, spoil: func(d string) error { return os.WriteFile(d+"/snmpv3-n.json", []byte("{"), 0o600) }, want: "engine state"},
		"an SNMP channel that starts well": {doc: `{"channels":[{"name":"n","type":"snmpv3","addr":"192.0.2.9:162","user":"u","auth":"sha256","auth_password_file":"DIR/p","priv":"aes128","priv_password_file":"DIR/p2"}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for n, b := range map[string]string{"otel.token": "t\n", "p": secret, "p2": secret + "-2", "alarms.json": strings.ReplaceAll(c.doc, "DIR", dir)} {
				if n == "alarms.json" && c.doc == "" {
					continue
				}
				if err := os.WriteFile(dir+"/"+n, []byte(b), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if c.spoil != nil {
				if err := c.spoil(dir); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			f := &fakeHelper{res: filesweb.Result{OK: true}}
			h := newHarnessWith(t, func(d *Deps) {
				d.Files, d.ChannelsFile, d.ChannelsDir, d.ChannelsState = f, dir+"/alarms.json", dir, dir
				if c.collector {
					d.AuditForward = func() ForwardStatus { return ForwardStatus{} }
				}
			})
			r := h.do("POST", "/v1/channels/restart", h.login("alice"), nil)
			if strings.Contains(string(r.body), secret) || strings.Contains(h.auditText(), secret) {
				t.Errorf("a secret is in the answer: %s", r.body)
			}
			if c.want == "" {
				if r.status != 204 || len(f.got) != 1 {
					t.Errorf("%d %s", r.status, r.body)
				}
			} else if r.status != 422 || !strings.Contains(strings.ReplaceAll(string(r.body), `\"`, `"`), c.want) || len(f.got) != 0 {
				t.Errorf("%d %s, the helper was asked %d times", r.status, r.body, len(f.got))
			}
			if after, err := os.ReadDir(dir); err != nil || len(after) != len(before) {
				t.Errorf("the check left files: %v %v", after, err)
			}
		})
	}
}

// The file helper checks that a key is a key, not whose it is: another one put over the key of a channel is found before the restart.
func TestARestartIsRefusedWhenTheKeyOfAChannelWasReplaced(t *testing.T) {
	h, f, dir := channelsHarness(t, "")
	pair := func() (cert, key []byte) {
		c := servedCert(t, time.Now().Add(time.Hour))
		kd, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	}
	cert, key := pair()
	_, other := pair()
	doc := `{"channels":[{"name":"log","type":"syslog","addr":"logs.example.org:6514","cert_file":"` + dir + `/c.crt","key_file":"` + dir + `/c.key"}]}`
	tok := h.login("alice")
	for _, k := range [][]byte{key, other} {
		for n, b := range map[string][]byte{"c.crt": cert, "c.key": k, "alarms.json": []byte(doc)} {
			if err := os.WriteFile(dir+"/"+n, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want := 204
		if &k[0] == &other[0] {
			want = 422
		}
		if r := h.do("POST", "/v1/channels/restart", tok, nil); r.status != want {
			t.Errorf("%d %s, want %d", r.status, r.body, want)
		}
	}
	if len(f.got) != 1 {
		t.Errorf("the helper was asked %d times", len(f.got))
	}
}

func TestTheNameOfTheAuditCollectorsChannelIsRefusedWhenThereIsOne(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/otel.token", []byte("t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{"channels": []any{map[string]any{"name": "syslog", "type": "otlp", "url": "https://o.example.org", "bearer_file": dir + "/otel.token"}}}
	for _, collector := range []bool{true, false} {
		f := &fakeHelper{res: filesweb.Result{OK: true}}
		h := newHarnessWith(t, func(d *Deps) {
			d.Files, d.ChannelsFile, d.ChannelsDir = f, dir+"/alarms.json", dir
			if collector {
				d.AuditForward = func() ForwardStatus { return ForwardStatus{} }
			}
		})
		r := h.do("PUT", "/v1/channels", h.login("alice"), doc)
		if refused := r.status == 422 && len(f.got) == 0; refused != collector {
			t.Errorf("collector %v: %d %s", collector, r.status, r.body)
		}
	}
}

// The earlier files of a change of the console may still go back: what is uploaded meanwhile would be lost with them.
func TestNoFileIsTakenWhileAChangeOfTheConsoleWaits(t *testing.T) {
	f, waits := &fakeHelper{res: filesweb.Result{OK: true}}, "a change waits until 10:09 UTC"
	h := newHarnessWith(t, func(d *Deps) { d.Files, d.ConsoleWaits = f, func() string { return waits } })
	admin := h.login("alice")
	body := map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("x"))}
	try := func(want int) {
		t.Helper()
		for _, c := range []struct {
			m, p string
			b    any
		}{{"PUT", "/v1/files/tls/a.pem", body}, {"PUT", "/v1/files/ha/fence.cred", body}, {"PUT", "/v1/files/capture/ops.secret", body}, {"PUT", "/v1/files/sso/ca.pem", body}, {"DELETE", "/v1/files/tls/a.pem", nil}, {"PUT", "/v1/channels", map[string]any{"channels": []any{}}}} {
			r := h.do(c.m, c.p, admin, c.b)
			if want == 409 && (r.status != 409 || r.errCode(t) != "console_change_waits" || !strings.Contains(string(r.body), "until 10:09 UTC")) || want == 200 && r.status/100 != 2 {
				t.Errorf("%s %s: %d %s", c.m, c.p, r.status, r.body)
			}
		}
	}
	try(409)
	if len(f.got) != 0 {
		t.Error("the helper was asked:", f.got)
	}
	waits = ""
	try(200)
}
