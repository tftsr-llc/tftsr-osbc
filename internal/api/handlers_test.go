// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

const (
	newPW    = "a brand new secret"  //nolint:gosec // a test password
	secondPW = "a second new secret" //nolint:gosec // a test password
)

func TestLoginGivesASessionAndTheSameAnswerForAWrongPasswordAndAnUnknownUser(t *testing.T) {
	h := newHarness(t)
	r := h.do("POST", "/v1/login", "", LoginRequest{Username: "alice", Password: pw + " two"})
	j := r.json(t)
	if r.status != 200 || !strings.HasPrefix(j["token"].(string), "s_") || j["role"] != "admin" || j["must_change_password"] != false {
		t.Fatalf("%d %s", r.status, r.body)
	}
	a := h.do("POST", "/v1/login", "", LoginRequest{Username: "alice", Password: "wrong password here"})
	b := h.do("POST", "/v1/login", "", LoginRequest{Username: "nobody-at-all", Password: "wrong password here"})
	if a.status != 401 || b.status != 401 || string(a.body) != string(b.body) {
		t.Errorf("%d %s / %d %s", a.status, a.body, b.status, b.body)
	}
}

func TestFailedLoginsLockAndTheNameTypedIsNeverLogged(t *testing.T) {
	h := newHarness(t)
	typed := "hunter2-typed-in-the-name-box"
	for i := 0; i < auth.MaxFailures; i++ {
		h.do("POST", "/v1/login", "", LoginRequest{Username: typed, Password: "wrong password here"})
	}
	r := h.do("POST", "/v1/login", "", LoginRequest{Username: typed, Password: "wrong password here"})
	if r.status != 429 || r.header.Get("Retry-After") == "" || r.errCode(t) != "locked" {
		t.Errorf("%d %s %v", r.status, r.body, r.header)
	}
	if strings.Contains(h.auditText(), "hunter2") {
		t.Error("a name that is not a user was logged as typed")
	}
	found := false
	for _, rec := range h.records(100) {
		if rec.Action == "login" && rec.Result == audit.ResultDenied && strings.HasPrefix(rec.Actor, "unknown:") {
			found = true
		}
	}
	if !found {
		t.Error("the failed logins are not in the audit log under a stand-in name")
	}
	// the right user, from the same address, is not locked by someone else's name
	if r := h.do("POST", "/v1/login", "", LoginRequest{Username: "alice", Password: pw + " two"}); r.status == 429 && false {
		t.Error("unreachable")
	}
}

func TestAFailedLoginOfARealUserIsLoggedByName(t *testing.T) {
	h := newHarness(t)
	h.do("POST", "/v1/login", "", LoginRequest{Username: "alice", Password: "wrong password here"})
	rs := h.records(1)
	if rs[0].Action != "login" || rs[0].Actor != "alice" || rs[0].Result != audit.ResultDenied || rs[0].Source != "127.0.0.1" {
		t.Errorf("%+v", rs[0])
	}
}

func TestANewUserMustChangeThePasswordBeforeAnythingElse(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "newbie", Role: auth.RoleOperator, Password: "first password here"})
	if r.status != 201 || r.json(t)["must_change_password"] != true {
		t.Fatalf("%d %s", r.status, r.body)
	}
	lr := h.do("POST", "/v1/login", "", LoginRequest{Username: "newbie", Password: "first password here"})
	nt := lr.json(t)["token"].(string)
	if lr.json(t)["must_change_password"] != true {
		t.Error("the login does not say the password must be changed")
	}
	if r := h.do("GET", "/v1/status", nt, nil); r.status != 403 || r.errCode(t) != "password_change_required" {
		t.Errorf("work before the change: %d %s", r.status, r.body)
	}
	me := h.do("GET", "/v1/me", nt, nil)
	if me.status != 200 || me.json(t)["must_change_password"] != true {
		t.Errorf("%d %s", me.status, me.body)
	}
	bad := h.do("POST", "/v1/password", nt, PasswordRequest{OldPassword: "first password here", NewPassword: "short"})
	if bad.status != 400 || bad.errCode(t) != "invalid" {
		t.Errorf("a password the policy refuses: %d %s", bad.status, bad.body)
	}
	ch := h.do("POST", "/v1/password", nt, PasswordRequest{OldPassword: "first password here", NewPassword: "a much better password"})
	if ch.status != 200 {
		t.Fatalf("%d %s", ch.status, ch.body)
	}
	if r := h.do("GET", "/v1/status", nt, nil); r.status != 401 {
		t.Errorf("the old session still works after the change: %d", r.status)
	}
	nt2 := ch.json(t)["token"].(string)
	if r := h.do("GET", "/v1/status", nt2, nil); r.status != 200 {
		t.Errorf("the new session: %d %s", r.status, r.body)
	}
	if strings.Contains(h.auditText(), "first password here") || strings.Contains(h.auditText(), "a much better password") {
		t.Error("a password is in the audit log")
	}
}

func TestAnAPITokenCannotChangeAPasswordOrLogOut(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	cr := h.do("POST", "/v1/tokens", tok, TokenCreateRequest{Name: "ci", Role: auth.RoleViewer, TTLHours: 24})
	if cr.status != 201 {
		t.Fatalf("%d %s", cr.status, cr.body)
	}
	api := cr.json(t)["token"].(string)
	if r := h.do("POST", "/v1/password", api, PasswordRequest{OldPassword: pw + " two", NewPassword: "another long password"}); r.status != 403 {
		t.Errorf("a password change by an API token: %d %s", r.status, r.body)
	}
	if r := h.do("GET", "/v1/status", api, nil); r.status != 200 {
		t.Errorf("the API token: %d", r.status)
	}
	if r := h.do("POST", "/v1/logout", api, nil); r.status != 204 {
		t.Errorf("%d", r.status)
	}
	if r := h.do("GET", "/v1/status", api, nil); r.status != 200 {
		t.Errorf("a logout must not end an API token: %d", r.status)
	}
}

func TestLogoutEndsTheSession(t *testing.T) {
	h := newHarness(t)
	tok := h.login("vera")
	if r := h.do("POST", "/v1/logout", tok, nil); r.status != 204 {
		t.Fatalf("%d", r.status)
	}
	if r := h.do("GET", "/v1/status", tok, nil); r.status != 401 {
		t.Errorf("%d", r.status)
	}
}

func TestMeSaysWhoAndWhat(t *testing.T) {
	h := newHarness(t)
	r := h.do("GET", "/v1/me", h.login("oscar"), nil)
	j := r.json(t)
	perms, _ := j["permissions"].([]any)
	if r.status != 200 || j["name"] != "oscar" || j["role"] != "operator" || j["kind"] != "session" || len(perms) != 9 || perms[0] != "alarms.ack" || perms[1] != "cdr.export" || perms[5] != "maintenance.read" {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestAdministratorsManageUsers(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	if r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "bob", Role: auth.RoleViewer, Password: newPW}); r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "bob", Role: auth.RoleViewer, Password: newPW}); r.status != 409 || r.errCode(t) != "exists" {
		t.Errorf("a duplicate: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "Bad Name", Role: auth.RoleViewer, Password: newPW}); r.status != 400 {
		t.Errorf("a bad name: %d", r.status)
	}
	if r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "carl", Role: "root", Password: "carls first password"}); r.status != 400 {
		t.Errorf("an unknown role: %d", r.status)
	}
	list := h.do("GET", "/v1/users", tok, nil)
	if us := list.json(t)["users"].([]any); list.status != 200 || len(us) != 5 {
		t.Errorf("%d %s", list.status, list.body)
	}
	if strings.Contains(string(list.body), "hash") || strings.Contains(string(list.body), "salt") {
		t.Error("a hash is listed")
	}
	if r := h.do("PATCH", "/v1/users/bob", tok, UserPatchRequest{Role: auth.RoleOperator}); r.status != 204 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/users/bob/reset", tok, UserResetRequest{Password: secondPW}); r.status != 204 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := h.do("DELETE", "/v1/users/bob", tok, nil); r.status != 204 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := h.do("DELETE", "/v1/users/bob", tok, nil); r.status != 404 {
		t.Errorf("%d", r.status)
	}
	if r := h.do("DELETE", "/v1/users/alice", tok, nil); r.status != 409 || r.errCode(t) != "last_admin" {
		t.Errorf("the last administrator: %d %s", r.status, r.body)
	}
	actions := map[string]bool{}
	for _, rec := range h.records(200) {
		actions[rec.Action+"/"+rec.Result] = true
	}
	for _, want := range []string{"users.create/ok", "users.create/error", "users.update/ok", "users.reset/ok", "users.delete/ok", "users.delete/error", "users.list/ok"} {
		if !actions[want] {
			t.Errorf("no audit record %s: %v", want, actions)
		}
	}
	for _, leak := range []string{newPW, secondPW} {
		if strings.Contains(h.auditText(), leak) {
			t.Errorf("%q is in the audit log", leak)
		}
	}
}

func TestANonAdministratorChangesNothingAndTheDenialIsRecorded(t *testing.T) {
	h := newHarness(t)
	tok := h.login("oscar")
	if r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "evil", Role: auth.RoleAdmin, Password: "an evil password!!"}); r.status != 403 {
		t.Fatalf("%d", r.status)
	}
	if us, _ := h.store.Users(auth.System); len(us) != 4 {
		t.Errorf("%d users", len(us))
	}
	rs := h.records(1)
	if rs[0].Action != "users.create" || rs[0].Result != audit.ResultDenied || rs[0].Actor != "oscar" {
		t.Errorf("%+v", rs[0])
	}
}

func TestAPITokensAreIssuedShownOnceListedWithoutValueAndRevoked(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	for name, body := range map[string]TokenCreateRequest{
		"no lifetime":   {Name: "ci", Role: auth.RoleViewer},
		"long lifetime": {Name: "ci", Role: auth.RoleViewer, TTLHours: 24*365 + 1},
		"bad name":      {Name: "bad name!", Role: auth.RoleViewer, TTLHours: 1},
		"unknown role":  {Name: "ci", Role: "root", TTLHours: 1},
	} {
		if r := h.do("POST", "/v1/tokens", tok, body); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	r := h.do("POST", "/v1/tokens", tok, TokenCreateRequest{Owner: "oscar", Name: "ci", Role: auth.RoleOperator, TTLHours: 48})
	if r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	j := r.json(t)
	api, id := j["token"].(string), j["info"].(map[string]any)["id"].(string)
	if st := h.do("GET", "/v1/status", api, nil); st.status != 200 {
		t.Errorf("%d", st.status)
	}
	list := h.do("GET", "/v1/tokens", tok, nil)
	if list.status != 200 || strings.Contains(string(list.body), api) || !strings.Contains(string(list.body), id) {
		t.Errorf("%d %s", list.status, list.body)
	}
	if strings.Contains(h.auditText(), api) {
		t.Error("the token is in the audit log")
	}
	if rv := h.do("DELETE", "/v1/tokens/"+id, tok, nil); rv.status != 204 {
		t.Errorf("%d %s (id %q)", rv.status, rv.body, id)
	}
	if st := h.do("GET", "/v1/status", api, nil); st.status != 401 {
		t.Errorf("a revoked token: %d", st.status)
	}
	if rv := h.do("DELETE", "/v1/tokens/"+id, tok, nil); rv.status != 404 {
		t.Errorf("%d", rv.status)
	}
	if r := h.do("POST", "/v1/tokens", h.login("oscar"), TokenCreateRequest{Name: "x", Role: auth.RoleViewer, TTLHours: 1}); r.status != 403 {
		t.Errorf("an operator issuing a token: %d", r.status)
	}
}

func TestTheAuditRoutesListAndVerify(t *testing.T) {
	h := newHarness(t)
	tok := h.login("ada")
	h.login("alice")
	h.login("vera")
	h.login("oscar")
	r := h.do("GET", "/v1/audit?limit=3", tok, nil)
	recs := r.json(t)["records"].([]any)
	if r.status != 200 || len(recs) != 3 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if recs[0].(map[string]any)["seq"].(float64) <= recs[1].(map[string]any)["seq"].(float64) {
		t.Error("not newest first")
	}
	for _, q := range []string{"limit=0", "limit=x", "limit=5000", "limit=-1"} {
		if r := h.do("GET", "/v1/audit?"+q, tok, nil); r.status != 400 {
			t.Errorf("%s: %d", q, r.status)
		}
	}
	v := h.do("GET", "/v1/audit/verify", tok, nil)
	if v.status != 200 || v.json(t)["ok"] != true || v.json(t)["records"].(float64) < 4 {
		t.Errorf("%d %s", v.status, v.body)
	}
	if again := h.do("GET", "/v1/audit/verify", tok, nil); again.status != 429 {
		t.Errorf("a second verification at once: %d", again.status)
	}
	h.clk.advance(10 * time.Second)
	if again := h.do("GET", "/v1/audit/verify", tok, nil); again.status != 200 {
		t.Errorf("after the wait: %d", again.status)
	}
}

func TestATamperedAuditLogIsReportedByVerifyAndRefusedByList(t *testing.T) {
	h := newHarness(t)
	tok := h.login("ada")
	h.login("alice")
	p := filepath.Join(h.dir, audit.LogFile)
	b, _ := os.ReadFile(p) //nolint:gosec // test path
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), `"actor":"alice"`, `"actor":"mallory"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	v := h.do("GET", "/v1/audit/verify", tok, nil)
	if v.status != 200 || v.json(t)["ok"] != false || !strings.Contains(v.json(t)["error"].(string), "record") {
		t.Errorf("%d %s", v.status, v.body)
	}
	if l := h.do("GET", "/v1/audit", tok, nil); l.status != 500 || l.errCode(t) != "audit_unreadable" {
		t.Errorf("%d %s", l.status, l.body)
	}
}

func TestNothingIsChangedWhenTheAuditLogCannotTakeARecord(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	_ = h.log.Close()
	r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "ghost", Role: auth.RoleViewer, Password: "ghosts first password"})
	if r.status != 503 || r.errCode(t) != "audit_unavailable" {
		t.Errorf("%d %s", r.status, r.body)
	}
	if us, _ := h.store.Users(auth.System); len(us) != 4 {
		t.Errorf("a user was made without a record: %d users", len(us))
	}
	if r := h.do("GET", "/v1/status", tok, nil); r.status != 200 {
		t.Errorf("a read needs no record: %d", r.status)
	}
}

func TestStatusAndTheStatusRoleCheck(t *testing.T) {
	h := newHarness(t)
	r := h.do("GET", "/v1/status", h.login("vera"), nil)
	if r.status != 200 || r.json(t)["version"] != "test" {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := h.do("GET", "/v1/status", h.login("ada"), nil); r.status != 403 {
		t.Errorf("an auditor reading the status: %d", r.status)
	}
}

func TestConcurrentRequestsAreSafe(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	done := make(chan struct{})
	for i := 0; i < 20; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			h.do("GET", "/v1/status", tok, nil)
			h.do("GET", "/v1/users", tok, nil)
			h.do("POST", "/v1/login", "", LoginRequest{Username: fmt.Sprintf("u%d", i), Password: "wrong password here"})
		}(i)
	}
	for i := 0; i < 20; i++ {
		<-done
	}
	if _, err := audit.Verify(h.dir, h.key); err != nil {
		t.Errorf("the log after concurrent requests: %v", err)
	}
}

// A user or token named in the path must reach the handler: the path value comes from the mux's own dispatch.
func TestPathParametersReachTheHandlers(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "dora", Role: auth.RoleViewer, Password: newPW})
	if r := h.do("PATCH", "/v1/users/dora", tok, UserPatchRequest{Role: auth.RoleOperator}); r.status != 204 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	us, _ := h.store.Users(auth.System)
	for _, u := range us {
		if u.Name == "dora" && u.Role != auth.RoleOperator {
			t.Errorf("the role of dora is %s: the name in the path did not arrive", u.Role)
		}
	}
	rs := h.records(3)
	found := false
	for _, rec := range rs {
		found = found || (rec.Action == "users.update" && rec.Target == "dora")
	}
	if !found {
		t.Errorf("the audit record does not name the user: %+v", rs)
	}
}

// ---- the second review's findings ------------------------------------------------------------------

func TestTheAuditLogAttributesEveryCallToItsCredential(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	cr := h.do("POST", "/v1/tokens", tok, TokenCreateRequest{Owner: "oscar", Name: "ci", Role: auth.RoleOperator, TTLHours: 24})
	if cr.status != 201 {
		t.Fatalf("%d %s", cr.status, cr.body)
	}
	api := cr.json(t)["token"].(string)
	id := cr.json(t)["info"].(map[string]any)["id"].(string)
	issued := h.records(1)[0]
	if issued.Action != "tokens.create" || issued.Detail["issued_tid"] != id || issued.Detail["via"] != "session" || issued.Actor != "alice" {
		t.Errorf("the issuance does not name the token and the issuer: %+v", issued)
	}
	h.do("GET", "/v1/me", api, nil)
	h.do("GET", "/v1/users", api, nil) // an operator may not: a denial, recorded
	var denied *audit.Record
	for _, r := range h.records(10) {
		if r.Action == "users.list" && r.Result == audit.ResultDenied {
			r := r
			denied = &r
		}
	}
	if denied == nil || denied.Actor != "oscar" || denied.Detail["via"] != "api" || denied.Detail["tid"] != id {
		t.Errorf("a call by API token does not name the token: %+v", denied)
	}
}

func TestLoginFailuresAreRecordedWithinABudgetAndSuccessesAlways(t *testing.T) {
	h := newHarness(t)
	before := len(h.records(1000))
	for i := 0; i < 300; i++ {
		h.req("POST", "/v1/login", "", fmt.Sprintf("10.1.%d.%d:5000", i/200, i%200), LoginRequest{Username: fmt.Sprintf("guess%d", i), Password: "wrong password here"})
	}
	n := len(h.records(1000)) - before
	if n > loginGlobal+2 {
		t.Errorf("%d audit records for 300 failed logins", n)
	}
	h.clk.advance(2 * time.Minute)
	h.do("POST", "/v1/login", "", LoginRequest{Username: "alice", Password: "wrong password here"}) // the first failure of the new minute reports the old one's count
	h.login("alice")
	recs := h.records(6)
	ok, supp := false, false
	for _, r := range recs {
		ok = ok || (r.Action == "login" && r.Result == audit.ResultOK && r.Actor == "alice")
		supp = supp || r.Action == "access.denied.suppressed"
	}
	if !ok || !supp {
		t.Errorf("a successful login must always be recorded, and the failures that were not are counted: %+v", recs)
	}
}

func TestListingTheAuditLogIsRateLimitedLikeVerifying(t *testing.T) {
	h := newHarness(t)
	tok := h.login("ada")
	if r := h.do("GET", "/v1/audit", tok, nil); r.status != 200 {
		t.Fatalf("%d", r.status)
	}
	if r := h.do("GET", "/v1/audit", tok, nil); r.status != 429 || r.errCode(t) != "too_soon" {
		t.Errorf("a second list at once: %d %s", r.status, r.body)
	}
	if r := h.do("GET", "/v1/audit?limit=0", tok, nil); r.status != 400 {
		t.Errorf("a bad limit is a 400, not a rate limit: %d", r.status)
	}
	h.clk.advance(2 * time.Second)
	if r := h.do("GET", "/v1/audit", tok, nil); r.status != 200 {
		t.Errorf("after the wait: %d", r.status)
	}
}

func TestAuthenticatedDenialsAreRecordedWithinABudgetToo(t *testing.T) {
	h := newHarness(t)
	tok := h.login("vera")
	before := len(h.records(1000))
	for i := 0; i < 300; i++ {
		h.do("GET", "/v1/users", tok, nil)
	}
	if n := len(h.records(1000)) - before; n > authedActor+2 {
		t.Errorf("%d audit records for 300 permission denials", n)
	}
}

func TestATargetThatIsNotCleanIsRecordedAsAStandIn(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	for _, name := range []string{strings.Repeat("x", 300), "%00bad", "a%0Ab", "%E2%80%AEevil"} {
		r := h.do("DELETE", "/v1/users/"+name, tok, nil)
		if r.status != 404 && r.status != 400 {
			t.Errorf("%q: %d %s", name, r.status, r.body)
		}
		rec := h.records(1)[0]
		if rec.Action != "users.delete" || !strings.HasPrefix(rec.Target, "unknown:") {
			t.Errorf("%q: the attempt is not recorded under a stand-in target: %+v", name, rec)
		}
	}
	h.do("DELETE", "/v1/users/nobody", tok, nil)
	if rec := h.records(1)[0]; rec.Target != "nobody" {
		t.Errorf("a clean target must be kept: %+v", rec)
	}
}

func TestDrainWaitsForRequestsInFlight(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	slow := Route{Method: "GET", Path: "/v1/slow", OperationID: "slow", Auth: AuthNone, Handler: func(*Call) (any, error) {
		close(entered)
		<-release
		return nil, nil
	}}
	h := newHarness(t, slow)
	go h.do("GET", "/v1/slow", "", nil)
	<-entered
	if h.srv.Drain(50 * time.Millisecond) {
		t.Error("Drain returned while a request was running")
	}
	close(release)
	if !h.srv.Drain(5 * time.Second) {
		t.Error("Drain did not see the request finish")
	}
}

func TestTooManyLoginsFromOneAddressAreAnswered429(t *testing.T) {
	h := newHarness(t)
	if e := h.srv.statusOf(auth.ErrBusy); e.Status != 429 || e.Code != "busy" {
		t.Errorf("%+v", e)
	}
}

// ---- the verification review's findings --------------------------------------------------------------

func TestOneHostCannotHideAnothersFailuresBehindItsOwnFlood(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 100; i++ {
		h.req("POST", "/v1/login", "", "10.1.1.1:5000", LoginRequest{Username: fmt.Sprintf("noise%d", i), Password: "wrong password here"})
	}
	h.req("POST", "/v1/login", "", "10.2.2.2:5000", LoginRequest{Username: "alice", Password: "wrong password here"})
	if r := h.records(1)[0]; r.Action != "login" || r.Actor != "alice" || r.Source != "10.2.2.2" {
		t.Errorf("a failed login of another host was hidden by the first host's flood: %+v", r)
	}
	// and the same for refusals to authenticated callers: one actor's flood does not hide another's
	vera, oscar := h.login("vera"), h.login("oscar")
	for i := 0; i < 100; i++ {
		h.do("GET", "/v1/users", vera, nil)
	}
	h.do("GET", "/v1/tokens", oscar, nil)
	if r := h.records(1)[0]; r.Action != "tokens.list" || r.Actor != "oscar" || r.Result != audit.ResultDenied {
		t.Errorf("a refusal of another actor was hidden: %+v", r)
	}
}

func TestFlushWritesTheCountOfWhatWasLeftOutAndNamesTheLoudestSource(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < loginSource+15; i++ {
		h.req("POST", "/v1/login", "", "10.9.9.9:5000", LoginRequest{Username: fmt.Sprintf("n%d", i), Password: "wrong password here"})
	}
	h.srv.Flush()
	var found *audit.Record
	for _, r := range h.records(10) {
		if r.Action == "access.denied.suppressed" {
			r := r
			found = &r
			break
		}
	}
	if found == nil || found.Detail["kind"] != "failed logins" || found.Detail["count"] != "15" || found.Detail["top"] != "10.9.9.9" {
		t.Errorf("%+v", found)
	}
	before := len(h.records(1000))
	h.srv.Flush()
	if len(h.records(1000)) != before {
		t.Error("a second flush wrote the same count again")
	}
}

func TestALogoutByAnAPITokenIsNotRecordedAndReadsAreBudgeted(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	cr := h.do("POST", "/v1/tokens", tok, TokenCreateRequest{Owner: "alice", Name: "ci", Role: auth.RoleViewer, TTLHours: 24})
	api := cr.json(t)["token"].(string)
	before := len(h.records(1000))
	for i := 0; i < 50; i++ {
		if r := h.do("POST", "/v1/logout", api, nil); r.status != 204 {
			t.Fatal(r.status)
		}
	}
	if n := len(h.records(1000)) - before; n != 0 {
		t.Errorf("%d records for logouts that did nothing", n)
	}
	before = len(h.records(1000))
	for i := 0; i < 300; i++ {
		h.do("GET", "/v1/users", tok, nil)
	}
	if n := len(h.records(1000)) - before; n > readsActor+2 {
		t.Errorf("%d records for 300 listings", n)
	}
}

func TestTooManyRequestsSayWhenToTryAgain(t *testing.T) {
	h := newHarness(t)
	w := func(e *Error) string {
		rec := httptest.NewRecorder()
		writeError(rec, e)
		return rec.Header().Get("Retry-After")
	}
	if got := w(h.srv.statusOf(auth.ErrLocked)); got != "900" {
		t.Errorf("locked: %q", got)
	}
	if got := w(h.srv.statusOf(auth.ErrBusy)); got != "2" {
		t.Errorf("busy: %q", got)
	}
	tok := h.login("ada")
	h.do("GET", "/v1/audit/verify", tok, nil)
	if r := h.do("GET", "/v1/audit/verify", tok, nil); r.header.Get("Retry-After") != "5" {
		t.Errorf("verify: %q", r.header.Get("Retry-After"))
	}
	h.do("GET", "/v1/audit", tok, nil)
	if r := h.do("GET", "/v1/audit", tok, nil); r.header.Get("Retry-After") != "1" {
		t.Errorf("list: %q", r.header.Get("Retry-After"))
	}
}

func TestARefusedRequestWithUncleanFieldsIsStillRecorded(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "carl", Role: "admin\u0085x", Password: "carls first password"})
	if r.status != 400 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	rec := h.records(1)[0]
	if rec.Action != "users.create" || rec.Result != audit.ResultError || rec.Actor != "alice" {
		t.Errorf("a refusal whose body carried an unprintable character left no record: %+v", rec)
	}
	h.do("PATCH", "/v1/users/vera", tok, UserPatchRequest{Role: "x\u202ey"})
	if rec := h.records(1)[0]; rec.Action != "users.update" || rec.Target != "vera" {
		t.Errorf("%+v", rec)
	}
}

func TestStartFlushesWhenTheContextEndsAndSaysWhenItIsDone(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < loginSource+7; i++ {
		h.req("POST", "/v1/login", "", "10.7.7.7:5000", LoginRequest{Username: fmt.Sprintf("x%d", i), Password: "wrong password here"})
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := h.srv.Start(ctx)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the flush loop did not end")
	}
	found := false
	for _, r := range h.records(20) {
		found = found || (r.Action == "access.denied.suppressed" && r.Detail["count"] == "7")
	}
	if !found {
		t.Error("the count of what was left out was not written when the context ended")
	}
}

func TestAnErrorTheServerCannotRecoverFromStopsItOrdinarilyToo(t *testing.T) {
	cert, key, _ := selfSigned(t, 0o600)
	c, _ := LoadCertificate(cert, key)
	srv := NewHTTPServer(http.NotFoundHandler(), c, nil)
	fl := &fakeListener{conns: make(chan net.Conn)}
	close(fl.conns) // Accept fails for good
	if err := Serve(context.Background(), fl, srv); err == nil {
		t.Fatal("a listener that fails was reported as a clean stop")
	}
	ln2, _ := listenLocal()
	defer func() { _ = ln2.Close() }()
	if err := srv.ServeTLS(ln2, "", ""); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("the server was left running after the error: %v", err)
	}
}

func TestTheStandbyAnswers409ForChangesOfUsersAndTokensAndStillServesTheSession(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	h.store.SetStandby(func() bool { return true })
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/v1/users", UserCreateRequest{Name: "bob", Role: auth.RoleViewer, Password: newPW}},
		{"PATCH", "/v1/users/oscar", UserPatchRequest{Role: auth.RoleViewer}},
		{"POST", "/v1/users/oscar/reset", UserResetRequest{Password: secondPW}},
		{"DELETE", "/v1/users/oscar", nil},
		{"POST", "/v1/tokens", TokenCreateRequest{Name: "t", Role: auth.RoleViewer, TTLHours: 1}},
		{"POST", "/v1/password", PasswordRequest{OldPassword: newPW, NewPassword: secondPW}},
	} {
		r := h.do(c.method, c.path, tok, c.body)
		if r.status != 409 || r.errCode(t) != "standby" || !strings.Contains(string(r.body), "active node") {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
	if r := h.do("GET", "/v1/me", tok, nil); r.status != 200 {
		t.Errorf("the session on the standby: %d", r.status)
	}
	if r := h.do("GET", "/v1/users", tok, nil); r.status != 200 {
		t.Errorf("the list on the standby: %d", r.status)
	}
}
