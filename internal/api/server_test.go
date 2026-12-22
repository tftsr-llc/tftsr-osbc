// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

const pw = "correct horse battery"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type harness struct {
	t     *testing.T
	srv   *Server
	store *auth.Store
	log   *audit.Log
	dir   string
	key   []byte
	clk   *clock
}

func newHarness(t *testing.T, extra ...Route) *harness {
	t.Helper()
	return newHarnessWith(t, nil, extra...)
}

// newHarnessWith is newHarness with a change to the server's dependencies.
func newHarnessWith(t *testing.T, mod func(*Deps), extra ...Route) *harness {
	t.Helper()
	base := t.TempDir()
	store, err := auth.NewStoreCost(filepath.Join(base, "auth", "auth.json"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := bytes.Repeat([]byte{7}, 32)
	dir := filepath.Join(base, "audit")
	log, err := audit.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	clk := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	deps := Deps{Auth: store, Audit: log, AuditDir: dir, AuditKey: key, Version: "test", Now: clk.now, Extra: extra,
		Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("10.0.0.0/8")}}
	if mod != nil {
		mod(&deps)
	}
	srv, err := New(deps)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, srv: srv, store: store, log: log, dir: dir, key: key, clk: clk}
	h.user("alice", auth.RoleAdmin)
	h.user("oscar", auth.RoleOperator)
	h.user("vera", auth.RoleViewer)
	h.user("ada", auth.RoleAuditor)
	return h
}

// user makes a user whose password change is done, so that the user can work.
func (h *harness) user(name string, role auth.Role) {
	h.t.Helper()
	if err := h.store.CreateUser(auth.System, name, role, pw); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.store.ChangePassword(name, pw, pw+" two", "192.0.2.250"); err != nil {
		h.t.Fatal(err)
	}
}

type resp struct {
	status int
	header http.Header
	body   []byte
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("not json: %q", r.body)
	}
	return m
}

func (r resp) errCode(t *testing.T) string {
	t.Helper()
	e, _ := r.json(t)["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func (h *harness) req(method, path, token, from string, body any) resp {
	h.t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case []byte:
		rd = bytes.NewReader(b)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		j, err := json.Marshal(b)
		if err != nil {
			h.t.Fatal(err)
		}
		rd = bytes.NewReader(j)
	}
	r := httptest.NewRequestWithContext(context.Background(), method, path, rd)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if from == "" {
		from = "127.0.0.1:40000"
	}
	r.RemoteAddr = from
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, r)
	return resp{status: w.Code, header: w.Header(), body: w.Body.Bytes()}
}

func (h *harness) do(method, path, token string, body any) resp {
	return h.req(method, path, token, "", body)
}

func (h *harness) login(name string) string {
	h.t.Helper()
	r := h.do("POST", "/v1/login", "", LoginRequest{Username: name, Password: pw + " two"})
	if r.status != 200 {
		h.t.Fatalf("login %s: %d %s", name, r.status, r.body)
	}
	return r.json(h.t)["token"].(string)
}

func (h *harness) records(n int) []audit.Record {
	h.t.Helper()
	rs, err := audit.Read(h.dir, h.key, n)
	if err != nil {
		h.t.Fatal(err)
	}
	return rs
}

func (h *harness) auditText() string {
	b, err := os.ReadFile(filepath.Join(h.dir, audit.LogFile)) //nolint:gosec // test path
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

// ---- the access list and the pipeline --------------------------------------------------------------

func TestTheServerNeedsAnAccessListAndTheStores(t *testing.T) {
	if _, err := New(Deps{}); err == nil {
		t.Error("a server without stores was built")
	}
	h := newHarness(t)
	if _, err := New(Deps{Auth: h.store, Audit: h.log, AuditDir: h.dir, AuditKey: h.key}); err == nil {
		t.Error("a server with an empty access list (default deny) was built")
	}
}

func TestARequestFromOutsideTheAccessListIsRefusedBeforeAnythingElse(t *testing.T) {
	h := newHarness(t)
	for _, p := range []string{"/v1/openapi.json", "/v1/login", "/v1/status", "/nowhere"} {
		r := h.req("GET", p, "", "203.0.113.9:5555", nil)
		if r.status != 403 || r.errCode(t) != "forbidden_source" {
			t.Errorf("%s from outside: %d %s", p, r.status, r.body)
		}
	}
	if r := h.req("GET", "/v1/status", "", "[2001:db8::1]:5555", nil); r.status != 403 {
		t.Errorf("an IPv6 address outside the list: %d", r.status)
	}
	if r := h.req("GET", "/v1/openapi.json", "", "[::1]:5555", nil); r.status != 200 {
		t.Errorf("an IPv6 address in the list: %d", r.status)
	}
	if r := h.req("GET", "/v1/openapi.json", "", "[::ffff:10.1.2.3]:5555", nil); r.status != 200 {
		t.Errorf("an IPv4-mapped address of a listed network: %d", r.status)
	}
	if r := h.req("GET", "/v1/status", "", "garbage", nil); r.status != 403 {
		t.Errorf("an unreadable remote address: %d", r.status)
	}
	found := false
	for _, rec := range h.records(50) {
		found = found || rec.Action == "access.denied"
	}
	if !found {
		t.Error("the refusals are not in the audit log")
	}
}

func TestEveryResponseCarriesTheSecurityHeaders(t *testing.T) {
	h := newHarness(t)
	for _, r := range []resp{h.do("GET", "/v1/openapi.json", "", nil), h.do("GET", "/v1/status", "", nil), h.do("GET", "/nowhere", "", nil),
		h.do("DELETE", "/v1/status", "", nil), h.req("GET", "/v1/status", "", "203.0.113.9:1", nil)} {
		for k, want := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000; includeSubDomains"} {
			if got := r.header.Get(k); got != want {
				t.Errorf("%d: %s = %q", r.status, k, got)
			}
		}
		if !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") || !strings.Contains(r.header.Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%d: %v", r.status, r.header)
		}
	}
}

func TestUnknownPathsAndMethodsAreJSONErrors(t *testing.T) {
	h := newHarness(t)
	if r := h.do("GET", "/v1/nope", "", nil); r.status != 404 || r.errCode(t) != "not_found" {
		t.Errorf("%d %s", r.status, r.body)
	}
	r := h.do("PUT", "/v1/status", "", nil)
	if r.status != 405 || r.errCode(t) != "method_not_allowed" || !strings.Contains(r.header.Get("Allow"), "GET") {
		t.Errorf("%d %s %v", r.status, r.body, r.header)
	}
}

// ---- conformance: the table, the mux and the document agree ---------------------------------------

func pathFor(p string) string {
	for _, name := range []string{"{name}", "{id}", "{uid}"} {
		p = strings.ReplaceAll(p, name, "someone")
	}
	return p
}

func TestEveryRouteThatNeedsAuthenticationRefusesAnAnonymousRequest(t *testing.T) {
	walkAnonymous(t, newHarness(t), 10)
}

func TestEveryConfigurationRouteRefusesAnAnonymousRequestToo(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	walkAnonymous(t, h, 19)
}

func walkAnonymous(t *testing.T, h *harness, atLeast int) {
	t.Helper()
	n := 0
	for _, rt := range h.srv.Routes() {
		r := h.do(rt.Method, pathFor(rt.Path), "", nil)
		if rt.Auth == AuthNone {
			if r.status == 401 || r.status == 403 || r.status == 404 || r.status == 405 {
				t.Errorf("%s %s needs no authentication but answered %d", rt.Method, rt.Path, r.status)
			}
			continue
		}
		n++
		if r.status != 401 || r.header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s %s without a token: %d %s", rt.Method, rt.Path, r.status, r.body)
		}
		// a malformed or unknown token is refused the same way
		for _, tok := range []string{"x", "s_" + strings.Repeat("A", 43), "osbc_" + strings.Repeat("A", 43)} {
			if r := h.do(rt.Method, pathFor(rt.Path), tok, nil); r.status != 401 {
				t.Errorf("%s %s with token %q: %d", rt.Method, rt.Path, tok, r.status)
			}
		}
	}
	if n < atLeast {
		t.Errorf("only %d protected routes were walked", n)
	}
}

func TestEveryRouteGivesEachRoleExactlyItsPermissions(t *testing.T) {
	walkRoles(t, newHarness(t))
}

func TestEveryConfigurationRouteGivesEachRoleExactlyItsPermissions(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	walkRoles(t, h)
}

func walkRoles(t *testing.T, h *harness) {
	t.Helper()
	roles := map[auth.Role]string{auth.RoleAdmin: h.login("alice"), auth.RoleOperator: h.login("oscar"), auth.RoleViewer: h.login("vera"), auth.RoleAuditor: h.login("ada")}
	for _, rt := range h.srv.Routes() {
		if rt.Auth != AuthPermission {
			continue
		}
		for role, tok := range roles {
			r := h.do(rt.Method, pathFor(rt.Path), tok, nil)
			has := role.Has(rt.Permission)
			switch {
			case !has && r.status != 403:
				t.Errorf("%s %s as %s (no %s): %d %s", rt.Method, rt.Path, role, rt.Permission, r.status, r.body)
			case has && (r.status == 403 || r.status == 401):
				t.Errorf("%s %s as %s (has %s): %d %s", rt.Method, rt.Path, role, rt.Permission, r.status, r.body)
			}
		}
	}
}

func TestTheOpenAPIDocumentIsTheRouteTable(t *testing.T) {
	checkDocument(t, newHarness(t))
}

func TestTheOpenAPIDocumentIsTheRouteTableWithTheConfigurationRoutes(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	checkDocument(t, h)
}

func checkDocument(t *testing.T, h *harness) {
	t.Helper()
	r := h.do("GET", "/v1/openapi.json", "", nil)
	if r.status != 200 {
		t.Fatal(r.status)
	}
	doc := r.json(t)
	if doc["openapi"] != "3.1.0" || doc["info"].(map[string]any)["version"] != "test" {
		t.Errorf("%v", doc["info"])
	}
	paths := doc["paths"].(map[string]any)
	inTable := map[string]bool{}
	for _, rt := range h.srv.Routes() {
		key := strings.ToLower(rt.Method) + " " + rt.Path
		inTable[key] = true
		item, ok := paths[rt.Path].(map[string]any)
		if !ok {
			t.Errorf("%s is not in the document", key)
			continue
		}
		op, ok := item[strings.ToLower(rt.Method)].(map[string]any)
		if !ok {
			t.Errorf("%s is not in the document", key)
			continue
		}
		if op["operationId"] != rt.OperationID {
			t.Errorf("%s: operationId %v", key, op["operationId"])
		}
		sec, _ := op["security"].([]any)
		if (rt.Auth == AuthNone) != (len(sec) == 0) {
			t.Errorf("%s: security %v for auth mode %d", key, sec, rt.Auth)
		}
		if got, _ := op["x-permission"].(string); got != string(rt.Permission) {
			t.Errorf("%s: x-permission %q, table %q", key, got, rt.Permission)
		}
		if _, has := op["requestBody"]; has != (rt.Request != nil) {
			t.Errorf("%s: requestBody present = %v", key, has)
		}
		if aud, _ := op["x-audited"].(bool); aud != rt.Audited {
			t.Errorf("%s: x-audited %v, table %v", key, aud, rt.Audited)
		}
		for _, name := range pathParam.FindAllStringSubmatch(rt.Path, -1) {
			found := false
			for _, p := range op["parameters"].([]any) {
				found = found || p.(map[string]any)["name"] == name[1]
			}
			if !found {
				t.Errorf("%s: path parameter %s is not described", key, name[1])
			}
		}
	}
	for p, item := range paths {
		for m := range item.(map[string]any) {
			if !inTable[m+" "+p] {
				t.Errorf("the document has %s %s, which is not in the table", m, p)
			}
		}
	}
	// every reference resolves
	comps := doc["components"].(map[string]any)["schemas"].(map[string]any)
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok {
				name := strings.TrimPrefix(ref, "#/components/schemas/")
				if _, ok := comps[name]; !ok {
					t.Errorf("dangling reference %s", ref)
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(doc)
	if _, ok := doc["components"].(map[string]any)["securitySchemes"].(map[string]any)["bearerAuth"]; !ok {
		t.Error("no bearer scheme")
	}
}

func TestTheTableRefusesMistakes(t *testing.T) {
	h := newHarness(t)
	ok := func(*Call) (any, error) { return nil, nil }
	bad := map[string]Route{
		"no handler":             {Method: "GET", Path: "/v1/x", OperationID: "x"},
		"no operation id":        {Method: "GET", Path: "/v1/x", Handler: ok},
		"outside /v1":            {Method: "GET", Path: "/x", OperationID: "x", Handler: ok},
		"permission not named":   {Method: "GET", Path: "/v1/x", OperationID: "x", Auth: AuthPermission, Handler: ok},
		"permission not checked": {Method: "GET", Path: "/v1/x", OperationID: "x", Auth: AuthToken, Permission: auth.PermStatusRead, Handler: ok},
		"body on a GET":          {Method: "GET", Path: "/v1/x", OperationID: "x", Request: LoginRequest{}, Handler: ok},
		"duplicate operation":    {Method: "GET", Path: "/v1/x", OperationID: "status", Handler: ok},
		"duplicate route":        {Method: "GET", Path: "/v1/status", OperationID: "other", Handler: ok},
	}
	for name, rt := range bad {
		if _, err := New(Deps{Auth: h.store, Audit: h.log, AuditDir: h.dir, AuditKey: h.key, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Extra: []Route{rt}}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestSourceKeysCountAnIPv6HostByItsPrefix(t *testing.T) {
	if got := sourceKey(netip.MustParseAddr("192.0.2.7")); got != "192.0.2.7" {
		t.Error(got)
	}
	a, b := sourceKey(netip.MustParseAddr("2001:db8:1:2::1")), sourceKey(netip.MustParseAddr("2001:db8:1:2:ffff::9"))
	if a != b || !strings.HasSuffix(a, "/64") {
		t.Errorf("%s %s", a, b)
	}
}

// ---- request decoding ------------------------------------------------------------------------------

func TestTheBodyIsDecodedStrictly(t *testing.T) {
	h := newHarness(t)
	good := `{"username":"alice","password":"x"}`
	for name, tc := range map[string]struct {
		body string
		ct   string
		want int
	}{
		"unknown field":      {`{"username":"alice","password":"x","extra":1}`, "application/json", 400},
		"two values":         {good + good, "application/json", 400},
		"text after":         {good + " nope", "application/json", 400},
		"a brace after":      {good + "}", "application/json", 400},
		"not json":           {"username=alice", "application/json", 400},
		"wrong content type": {good, "text/plain", 415},
		"no content type":    {good, "", 415},
		"wrong charset":      {good, "application/json; charset=latin1", 415},
		"json with charset":  {good, "application/json; charset=utf-8", 401},
	} {
		r := httptest.NewRequestWithContext(context.Background(), "POST", "/v1/login", strings.NewReader(tc.body))
		if tc.ct != "" {
			r.Header.Set("Content-Type", tc.ct)
		}
		r.RemoteAddr = "127.0.0.1:1"
		w := httptest.NewRecorder()
		h.srv.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	big := `{"username":"` + strings.Repeat("a", maxBody) + `","password":"x"}`
	if r := h.do("POST", "/v1/login", "", big); r.status != 413 {
		t.Errorf("a body over the limit: %d", r.status)
	}
	if r := h.do("GET", "/v1/status", h.login("alice"), `{"x":1}`); r.status != 400 {
		t.Errorf("a body on a route that takes none: %d", r.status)
	}
}

func TestTheAuthorizationHeaderIsReadStrictly(t *testing.T) {
	h := newHarness(t)
	tok := h.login("alice")
	mk := func(vals ...string) int {
		r := httptest.NewRequestWithContext(context.Background(), "GET", "/v1/status", nil)
		r.RemoteAddr = "127.0.0.1:1"
		for _, v := range vals {
			r.Header.Add("Authorization", v)
		}
		w := httptest.NewRecorder()
		h.srv.ServeHTTP(w, r)
		return w.Code
	}
	if got := mk("Bearer " + tok); got != 200 {
		t.Errorf("a good header: %d", got)
	}
	if got := mk("bearer " + tok); got != 200 {
		t.Errorf("the scheme is case-insensitive: %d", got)
	}
	for name, vals := range map[string][]string{"two headers": {"Bearer " + tok, "Bearer " + tok}, "basic": {"Basic " + tok}, "no token": {"Bearer "},
		"token with a space": {"Bearer " + tok + " x"}, "token only": {tok}} {
		if got := mk(vals...); got != 401 {
			t.Errorf("%s: %d", name, got)
		}
	}
}

func TestAnUnauthenticatedFloodDoesNotFillTheAuditLog(t *testing.T) {
	h := newHarness(t)
	before := len(h.records(1000))
	for i := 0; i < 300; i++ {
		h.do("GET", "/v1/status", fmt.Sprintf("s_%043d", i), nil)
	}
	n := len(h.records(1000)) - before
	if n > preSource+2 {
		t.Errorf("%d audit records for 300 invalid tokens", n)
	}
	h.clk.advance(2 * time.Minute)
	h.do("GET", "/v1/status", "s_"+strings.Repeat("Z", 43), nil)
	found := false
	for _, rec := range h.records(1000) {
		found = found || rec.Action == "access.denied.suppressed"
	}
	if !found {
		t.Error("the refusals that were not recorded are not counted anywhere")
	}
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}
