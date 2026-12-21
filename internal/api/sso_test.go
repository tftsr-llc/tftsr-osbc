// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/sso"
)

// stubSSO is the provider side: what the protocol code (tested in internal/sso against fake providers) would answer.
type stubSSO struct {
	set       sso.Settings
	providers []sso.Provider
	codes     map[string]sso.Identity
	n         int

	beginErr    error
	completeID  sso.Identity
	completeErr error
	ldapID      sso.Identity
	ldapErr     error
	testErr     error
	seenBinding string
	seenState   string
	setErr      error
	ldapAsked   int
}

func (s *stubSSO) Providers() []sso.Provider { return s.providers }
func (s *stubSSO) OIDCBegin(context.Context) (string, string, error) {
	if s.beginErr != nil {
		return "", "", s.beginErr
	}
	return "https://idp.example.com/authorize?state=abc", "binding-value-0123456789012345678901234567890123", nil
}
func (s *stubSSO) OIDCComplete(_ context.Context, state, code, binding string) (sso.Identity, error) {
	s.seenState, s.seenBinding = state, binding
	if s.completeErr != nil {
		return sso.Identity{}, s.completeErr
	}
	return s.completeID, nil
}
func (s *stubSSO) LDAPLogin(_ context.Context, user, pw string) (sso.Identity, error) {
	s.ldapAsked++
	if s.ldapErr != nil {
		return sso.Identity{}, s.ldapErr
	}
	if pw != "right" {
		return sso.Identity{}, sso.ErrDenied
	}
	id := s.ldapID
	id.Name = "ldap:" + strings.ToLower(user)
	return id, nil
}
func (s *stubSSO) Test(context.Context, string) error { return s.testErr }
func (s *stubSSO) IssueCode(id sso.Identity) (string, error) {
	if s.codes == nil {
		s.codes = map[string]sso.Identity{}
	}
	s.n++
	c := fmt.Sprintf("code-%s%d", strings.Repeat("x", 40), s.n)
	s.codes[c] = id
	return c, nil
}
func (s *stubSSO) Redeem(c string) (sso.Identity, bool) {
	id, ok := s.codes[c]
	delete(s.codes, c)
	return id, ok
}
func (s *stubSSO) Settings() sso.Settings { return s.set }
func (s *stubSSO) SecretDir() string      { return "/etc/osbc/sso" }
func (s *stubSSO) SetSettings(n sso.Settings) error {
	if s.setErr != nil {
		return s.setErr
	}
	s.set = n
	return nil
}

func ssoHarness(t *testing.T) (*harness, *stubSSO) {
	t.Helper()
	st := &stubSSO{providers: []sso.Provider{{ID: "oidc", Name: "Keycloak"}, {ID: "ldap", Name: "Corp"}},
		completeID: sso.Identity{Realm: "oidc", Name: "oidc:erin", Role: auth.RoleOperator, RoleSource: "claim groups=ops"},
		ldapID:     sso.Identity{Realm: "ldap", Role: auth.RoleViewer, RoleSource: "group cn=v"}}
	return newHarnessWith(t, func(d *Deps) { d.SSO = st }), st
}

func (h *harness) get(path string, cookie string) resp {
	h.t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), "GET", path, nil)
	r.RemoteAddr = "127.0.0.1:40000"
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	return resp{status: w.Code, header: w.Header(), body: w.Body.Bytes()}
}

func TestTheLoginPageLearnsWhichSignInsAreOnWithoutALogin(t *testing.T) {
	h, _ := ssoHarness(t)
	r := h.do("GET", "/v1/sso/providers", "", nil)
	if r.status != 200 || !strings.Contains(string(r.body), `"Keycloak"`) || !strings.Contains(string(r.body), `"ldap"`) {
		t.Errorf("%d %s", r.status, r.body)
	}
	h2 := newHarness(t) // a server with no single sign-on at all
	if r := h2.do("GET", "/v1/sso/providers", "", nil); r.status != 200 || strings.Contains(string(r.body), `"id"`) {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestStartingAnOIDCLoginSendsTheBrowserToTheProviderWithABindingCookie(t *testing.T) {
	h, _ := ssoHarness(t)
	r := h.get("/v1/sso/oidc/start", "")
	if r.status != http.StatusFound || r.header.Get("Location") != "https://idp.example.com/authorize?state=abc" {
		t.Fatalf("%d %v", r.status, r.header)
	}
	c := r.header.Get("Set-Cookie")
	for _, want := range []string{"osbc_sso=binding-value", "HttpOnly", "Secure", "SameSite=Lax", "Path=/v1/sso/oidc", "Max-Age=600"} {
		if !strings.Contains(c, want) {
			t.Errorf("the cookie %q lacks %q", c, want)
		}
	}
}

func TestStartingWhileTheProviderIsDownSendsTheBrowserBackWithAShortReason(t *testing.T) {
	h, st := ssoHarness(t)
	st.beginErr = sso.ErrUnavailable
	r := h.get("/v1/sso/oidc/start", "")
	if r.status != http.StatusFound || r.header.Get("Location") != "/#sso_error=unavailable" {
		t.Errorf("%d %v", r.status, r.header)
	}
	st.beginErr = sso.ErrDisabled
	if r := h.get("/v1/sso/oidc/start", ""); r.header.Get("Location") != "/#sso_error=disabled" {
		t.Errorf("%v", r.header)
	}
}

func TestStartingLoginsIsLimitedPerSource(t *testing.T) {
	h, _ := ssoHarness(t)
	limited := false
	for i := 0; i < 100 && !limited; i++ {
		r := h.get("/v1/sso/oidc/start", "")
		limited = r.header.Get("Location") == "/#sso_error=busy"
	}
	if !limited {
		t.Error("one address could start any number of logins")
	}
}

func TestTheCallbackTradesTheProviderAnswerForAOneTimeCodeAndNeverPutsTheTokenInTheAddress(t *testing.T) {
	h, st := ssoHarness(t)
	r := h.get("/v1/sso/oidc/callback?state=S1&code=C1", "osbc_sso=bind1")
	if r.status != http.StatusFound {
		t.Fatalf("%d %s", r.status, r.body)
	}
	loc := r.header.Get("Location")
	if !strings.HasPrefix(loc, "/#sso=") || strings.Contains(loc, "s_") && strings.Contains(loc, "token") {
		t.Fatalf("location %q", loc)
	}
	if st.seenState != "S1" || st.seenBinding != "bind1" {
		t.Errorf("state %q binding %q", st.seenState, st.seenBinding)
	}
	if c := r.header.Get("Set-Cookie"); !strings.Contains(c, "osbc_sso=;") && !strings.Contains(c, "Max-Age=0") && !strings.Contains(c, "Max-Age=-1") {
		t.Errorf("the binding cookie was not cleared: %q", c)
	}
	code := strings.TrimPrefix(loc, "/#sso=")
	ex := h.do("POST", "/v1/sso/exchange", "", map[string]string{"code": code})
	if ex.status != 200 {
		t.Fatalf("%d %s", ex.status, ex.body)
	}
	body := ex.json(t)
	tok, _ := body["token"].(string)
	if !strings.HasPrefix(tok, "s_") || body["role"] != "operator" {
		t.Errorf("%v", body)
	}
	if strings.Contains(loc, tok) {
		t.Error("the token is in the address")
	}
	me := h.do("GET", "/v1/me", tok, nil).json(t)
	if me["name"] != "oidc:erin" || me["role"] != "operator" || me["realm"] != "oidc" {
		t.Errorf("%v", me)
	}
	if again := h.do("POST", "/v1/sso/exchange", "", map[string]string{"code": code}); again.status != 401 {
		t.Errorf("a code worked twice: %d", again.status)
	}
}

func TestTheCallbackRefusesWhatIsNotACompleteAnswer(t *testing.T) {
	h, st := ssoHarness(t)
	cases := []struct{ name, path, cookie, want string }{
		{"no cookie", "/v1/sso/oidc/callback?state=S&code=C", "", "/#sso_error=denied"},
		{"no state", "/v1/sso/oidc/callback?code=C", "osbc_sso=b", "/#sso_error=denied"},
		{"no code", "/v1/sso/oidc/callback?state=S", "osbc_sso=b", "/#sso_error=denied"},
		{"provider error", "/v1/sso/oidc/callback?error=access_denied&state=S", "osbc_sso=b", "/#sso_error=denied"},
		{"two states", "/v1/sso/oidc/callback?state=S&state=T&code=C", "osbc_sso=b", "/#sso_error=denied"},
		{"huge state", "/v1/sso/oidc/callback?state=" + strings.Repeat("a", 5000) + "&code=C", "osbc_sso=b", "/#sso_error=denied"},
	}
	for _, c := range cases {
		st.seenState = ""
		r := h.get(c.path, c.cookie)
		if r.status != http.StatusFound || r.header.Get("Location") != c.want {
			t.Errorf("%s: %d %q", c.name, r.status, r.header.Get("Location"))
		}
		if st.seenState != "" {
			t.Errorf("%s: the provider code was asked to judge it", c.name)
		}
	}
	st.completeErr = sso.ErrNoRole
	if r := h.get("/v1/sso/oidc/callback?state=S&code=C", "osbc_sso=b"); r.header.Get("Location") != "/#sso_error=no_role" {
		t.Errorf("%v", r.header)
	}
	st.completeErr = sso.ErrUnavailable
	if r := h.get("/v1/sso/oidc/callback?state=S&code=C", "osbc_sso=b"); r.header.Get("Location") != "/#sso_error=unavailable" {
		t.Errorf("%v", r.header)
	}
	st.completeErr = sso.ErrDenied
	if r := h.get("/v1/sso/oidc/callback?state=S&code=C", "osbc_sso=b"); r.header.Get("Location") != "/#sso_error=denied" {
		t.Errorf("%v", r.header)
	}
	if n := len(st.codes); n != 0 {
		t.Errorf("%d codes were issued for refused logins", n)
	}
}

func TestTheExchangeTakesOnlyAWellFormedBodyWithAKnownCode(t *testing.T) {
	h, _ := ssoHarness(t)
	for _, b := range []any{map[string]string{"code": "nope"}, map[string]string{"code": ""}, `{"code":"x","extra":1}`, `[]`} {
		if r := h.do("POST", "/v1/sso/exchange", "", b); r.status != 401 && r.status != 400 {
			t.Errorf("%v: %d", b, r.status)
		}
	}
}

func TestLDAPLoginGivesASessionWithTheMappedRole(t *testing.T) {
	h, _ := ssoHarness(t)
	r := h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "Dora", "password": "right"})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	tok := r.json(t)["token"].(string)
	me := h.do("GET", "/v1/me", tok, nil).json(t)
	if me["name"] != "ldap:dora" || me["role"] != "viewer" || me["realm"] != "ldap" {
		t.Errorf("%v", me)
	}
	if got := h.do("GET", "/v1/status", tok, nil); got.status != 200 {
		t.Errorf("status %d", got.status)
	}
	if got := h.do("GET", "/v1/users", tok, nil); got.status != 403 {
		t.Errorf("a viewer listed the users: %d", got.status)
	}
}

func TestLDAPLoginFailuresAreTheSameWhateverTheCause(t *testing.T) {
	h, st := ssoHarness(t)
	r := h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "dora", "password": "wrong"})
	if r.status != 401 || r.errCode(t) != "invalid_credentials" {
		t.Errorf("%d %s", r.status, r.body)
	}
	st.ldapErr = sso.ErrNoRole
	if r := h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "dora", "password": "right"}); r.status != 403 || r.errCode(t) != "no_role" {
		t.Errorf("%d %s", r.status, r.body)
	}
	st.ldapErr = sso.ErrUnavailable
	if r := h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "dora", "password": "right"}); r.status != 503 || r.errCode(t) != "sso_unavailable" {
		t.Errorf("%d %s", r.status, r.body)
	}
	if strings.Contains(h.auditText(), "right") || strings.Contains(h.auditText(), "wrong") {
		t.Error("a password is in the audit log")
	}
}

func TestLDAPLoginLocksAfterRepeatedFailuresWithoutAskingTheDirectory(t *testing.T) {
	h, st := ssoHarness(t)
	for i := 0; i < auth.MaxFailures; i++ {
		h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "mal", "password": "wrong"})
	}
	asked := st.ldapAsked
	r := h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "mal", "password": "right"})
	if r.status != 429 || r.errCode(t) != "locked" || st.ldapAsked != asked {
		t.Errorf("%d %s (asked %d more times)", r.status, r.body, st.ldapAsked-asked)
	}
}

func TestLDAPLoginIsNotThereWhenItIsOff(t *testing.T) {
	h, _ := ssoHarness(t)
	h2 := newHarness(t)
	for _, hh := range []*harness{h2} {
		if r := hh.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "dora", "password": "right"}); r.status != 404 {
			t.Errorf("%d", r.status)
		}
	}
	st := h.srv.deps.SSO.(*stubSSO)
	st.ldapErr = sso.ErrDisabled
	if r := h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "dora", "password": "right"}); r.status != 404 {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestLDAPLoginAuditsSuccessByNameAndFailureWithoutTheTypedName(t *testing.T) {
	h, _ := ssoHarness(t)
	h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "typed-secret-in-wrong-box", "password": "wrong"})
	h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "dora", "password": "right"})
	text := h.auditText()
	if strings.Contains(text, "typed-secret-in-wrong-box") {
		t.Error("a name that failed to log in is in the audit log as typed")
	}
	rs := h.records(10)
	var okRec, failRec bool
	for _, r := range rs {
		if r.Action == "sso.ldap.login" && r.Result == "ok" && r.Actor == "ldap:dora" && r.Role == "viewer" {
			okRec = true
		}
		if r.Action == "sso.ldap.login" && r.Result != "ok" && strings.HasPrefix(r.Actor, "unknown:") {
			failRec = true
		}
	}
	if !okRec || !failRec {
		t.Errorf("ok record %v, failure record %v: %+v", okRec, failRec, rs)
	}
}

func TestAnExternalUserCannotChangeAPasswordNorBeManagedAsALocalUser(t *testing.T) {
	h, _ := ssoHarness(t)
	ldap := h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "dora", "password": "right"}).json(t)["token"].(string)
	if r := h.do("POST", "/v1/password", ldap, PasswordRequest{OldPassword: "x", NewPassword: pw + " three"}); r.status != 403 {
		t.Errorf("password change: %d", r.status)
	}
	admin := h.login("alice")
	for _, rq := range [][3]string{{"PATCH", "/v1/users/ldap:dora", `{"role":"admin"}`}, {"POST", "/v1/users/ldap:dora/reset", `{"password":"x"}`}, {"DELETE", "/v1/users/ldap:dora", ""}} {
		var body any
		if rq[2] != "" {
			body = rq[2]
		}
		r := h.do(rq[0], rq[1], admin, body)
		if r.status != 409 || r.errCode(t) != "external_user" {
			t.Errorf("%s %s: %d %s", rq[0], rq[1], r.status, r.body)
		}
	}
	if r := h.do("POST", "/v1/tokens", ldap, TokenCreateRequest{Name: "t", Role: auth.RoleViewer, TTLHours: 1}); r.status == 201 {
		t.Error("an API token was issued to an external user")
	}
}

func TestTheUsersListShowsTheExternalUsersWithTheirRoleSource(t *testing.T) {
	h, _ := ssoHarness(t)
	h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "dora", "password": "right"})
	r := h.do("GET", "/v1/users", h.login("alice"), nil)
	if r.status != 200 {
		t.Fatal(r.status)
	}
	ext, _ := r.json(t)["external"].([]any)
	if len(ext) != 1 {
		t.Fatalf("%s", r.body)
	}
	e := ext[0].(map[string]any)
	if e["name"] != "ldap:dora" || e["realm"] != "ldap" || e["role"] != "viewer" || e["role_source"] != "group cn=v" {
		t.Errorf("%v", e)
	}
}

func TestOnlyAnAdministratorReachesTheSSOSettings(t *testing.T) {
	h, _ := ssoHarness(t)
	for _, who := range []string{"oscar", "vera", "ada"} {
		tok := h.login(who)
		for _, rq := range [][2]string{{"GET", "/v1/sso/settings"}, {"PUT", "/v1/sso/settings"}, {"POST", "/v1/sso/test"}} {
			var body any
			if rq[0] != "GET" {
				body = map[string]any{}
			}
			if r := h.do(rq[0], rq[1], tok, body); r.status != 403 {
				t.Errorf("%s %s as %s: %d", rq[0], rq[1], who, r.status)
			}
		}
	}
	if r := h.do("GET", "/v1/sso/settings", "", nil); r.status != 401 {
		t.Errorf("no token: %d", r.status)
	}
}

func TestSettingsAreReadAndWrittenAndWritingEndsTheSSOSessions(t *testing.T) {
	h, st := ssoHarness(t)
	admin := h.login("alice")
	ext := h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "dora", "password": "right"}).json(t)["token"].(string)
	r := h.do("GET", "/v1/sso/settings", admin, nil)
	if r.status != 200 || !strings.Contains(string(r.body), `"secret_dir"`) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	put := h.do("PUT", "/v1/sso/settings", admin, map[string]any{"oidc": map[string]any{"enabled": false, "name": "KC", "issuer": "https://kc.example.com"}, "ldap": map[string]any{"enabled": false}})
	if put.status != 200 || st.set.OIDC.Name != "KC" {
		t.Fatalf("%d %s", put.status, put.body)
	}
	if got := h.do("GET", "/v1/me", ext, nil); got.status != 401 {
		t.Errorf("an SSO session survived a change of the settings: %d", got.status)
	}
	if got := h.do("GET", "/v1/me", admin, nil); got.status != 200 {
		t.Errorf("the local administrator's session ended: %d", got.status)
	}
	var rec bool
	for _, a := range h.records(10) {
		rec = rec || (a.Action == "sso.settings.set" && a.Result == "ok" && a.Actor == "alice")
	}
	if !rec {
		t.Error("the change was not recorded")
	}
}

func TestSettingsWithASecretInThemOrThatAreInvalidAreRefusedAndChangeNothing(t *testing.T) {
	h, st := ssoHarness(t)
	admin := h.login("alice")
	if r := h.do("PUT", "/v1/sso/settings", admin, `{"oidc":{"client_secret":"hunter2"}}`); r.status != 400 {
		t.Errorf("a secret in the document: %d", r.status)
	}
	st.setErr = &sso.SettingsError{Msg: "oidc: the issuer must be an https address"}
	r := h.do("PUT", "/v1/sso/settings", admin, map[string]any{})
	if r.status != 400 || !strings.Contains(string(r.body), "issuer") {
		t.Errorf("%d %s", r.status, r.body)
	}
	st.setErr = errors.New("disk full")
	if r := h.do("PUT", "/v1/sso/settings", admin, map[string]any{}); r.status != 500 || strings.Contains(string(r.body), "disk full") {
		t.Errorf("%d %s", r.status, r.body)
	}
	if strings.Contains(h.auditText(), "hunter2") {
		t.Error("a secret is in the audit log")
	}
}

func TestTheTestRouteReportsTheResultAndLogsNobodyIn(t *testing.T) {
	h, st := ssoHarness(t)
	admin := h.login("alice")
	r := h.do("POST", "/v1/sso/test", admin, map[string]string{"provider": "ldap"})
	if r.status != 200 || r.json(t)["ok"] != true {
		t.Errorf("%d %s", r.status, r.body)
	}
	st.testErr = sso.ErrUnavailable
	r = h.do("POST", "/v1/sso/test", admin, map[string]string{"provider": "oidc"})
	if r.status != 200 || r.json(t)["ok"] != false || r.json(t)["message"] == "" {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/sso/test", admin, map[string]string{"provider": "x"}); r.status != 400 {
		t.Errorf("%d", r.status)
	}
	if st.ldapAsked != 0 {
		t.Error("the test asked the directory to log somebody in")
	}
}

func TestTheOpenAPIDocumentHasTheSSORoutesWithoutQueryParameters(t *testing.T) {
	h, _ := ssoHarness(t)
	doc := string(h.do("GET", "/v1/openapi.json", "", nil).body)
	for _, id := range []string{"sso.providers", "sso.oidc.start", "sso.oidc.callback", "sso.exchange", "sso.ldap.login", "sso.settings.get", "sso.settings.set", "sso.test"} {
		if !strings.Contains(doc, `"`+id+`"`) {
			t.Errorf("%s is not in the document", id)
		}
	}
	if strings.Contains(doc, `"in": "query"`) {
		t.Error("a query parameter is declared (the command line client takes path parameters only)")
	}
	if u, _ := url.Parse("/v1/sso/exchange"); u == nil {
		t.Fatal()
	}
}

func TestSpacesInALDAPNameDoNotMakeAnotherCounter(t *testing.T) {
	h, st := ssoHarness(t)
	for i := 0; i < auth.MaxFailures; i++ {
		h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": strings.Repeat(" ", i) + "mal" + strings.Repeat(" ", i), "password": "wrong"})
	}
	asked := st.ldapAsked
	r := h.do("POST", "/v1/sso/ldap/login", "", map[string]string{"username": "  mal  ", "password": "right"})
	if r.status != 429 || st.ldapAsked != asked {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestTheSettingsRecordNamesTheGroupsThatMapToAdmin(t *testing.T) {
	h, _ := ssoHarness(t)
	h.do("PUT", "/v1/sso/settings", h.login("alice"), map[string]any{"oidc": map[string]any{"role_map": map[string]string{"osbc-admins": "admin", "v": "viewer"}}, "ldap": map[string]any{}})
	txt := h.auditText()
	if !strings.Contains(txt, "osbc-admins") || !strings.Contains(txt, "digest") {
		t.Error("the record of the settings change does not say what it grants")
	}
}
