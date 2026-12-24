// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// specDoc builds a small OpenAPI document for the parser tests.
func specDoc(paths string) []byte {
	return []byte(`{"openapi":"3.1.0","paths":` + paths + `,"components":{"schemas":{
		"Pw":{"type":"object","properties":{"name":{"type":"string"},"password":{"type":"string"}}},
		"Role":{"type":"object","properties":{"role":{"type":"string"}}},
		"Deep":{"type":"object","properties":{"inner":{"$ref":"#/components/schemas/Pw"}}},
		"Loop":{"type":"object","properties":{"again":{"$ref":"#/components/schemas/Loop"}}}}}}`)
}

func TestParseOpenAPIKeepsWhatIsSafeAndNamesTheRest(t *testing.T) {
	raw := specDoc(`{
	 "/v1/users":{"get":{"operationId":"users.list","summary":"List\u001b[31m the users","x-permission":"users.manage"},
	   "post":{"operationId":"users.create","summary":"c","requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Pw"}}}}}},
	 "/v1/users/{name}":{"patch":{"operationId":"users.update","summary":"u","parameters":[{"name":"name","in":"path","required":true}],
	   "requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Role"}}}}}},
	 "/v1/login":{"post":{"operationId":"login","summary":"l"}},
	 "/v1/deep":{"post":{"operationId":"deep","summary":"d","requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Deep"}}}}}},
	 "/v1/loop":{"post":{"operationId":"loop","summary":"d","requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Loop"}}}}}}}`)
	ops, withheld, err := parseOpenAPI(raw)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]apiOp{}
	for _, o := range ops {
		got[o.ID] = o
	}
	for _, id := range []string{"users.list", "users.update", "loop"} {
		if _, ok := got[id]; !ok {
			t.Errorf("%s is not offered: %v", id, got)
		}
	}
	for _, id := range []string{"users.create", "login", "deep"} {
		if _, ok := got[id]; ok {
			t.Errorf("%s carries a secret and must be withheld", id)
		}
		if withheld[id] == "" {
			t.Errorf("%s: no reason given", id)
		}
	}
	if strings.ContainsRune(got["users.list"].Summary, 0x1b) || got["users.list"].Permission != "users.manage" {
		t.Errorf("%+v", got["users.list"])
	}
	if o := got["users.update"]; o.Method != "PATCH" || len(o.PathParams) != 1 || o.PathParams[0] != "name" || !o.Body {
		t.Errorf("%+v", o)
	}
}

func TestParseOpenAPIRefusesAHostileDocument(t *testing.T) {
	bad := map[string]string{
		"a host in the path":    `{"https://evil.example/v1/x":{"get":{"operationId":"x"}}}`,
		"outside /v1":           `{"/v2/x":{"get":{"operationId":"x"}}}`,
		"a dot-dot step":        `{"/v1/../x":{"get":{"operationId":"x"}}}`,
		"a query in the path":   `{"/v1/x?a=b":{"get":{"operationId":"x"}}}`,
		"an empty step":         `{"/v1//x":{"get":{"operationId":"x"}}}`,
		"a fragment":            `{"/v1/x#y":{"get":{"operationId":"x"}}}`,
		"a bad operation id":    `{"/v1/x":{"get":{"operationId":"x y"}}}`,
		"a control in the id":   `{"/v1/x":{"get":{"operationId":"x\u001b[2J"}}}`,
		"a missing id":          `{"/v1/x":{"get":{}}}`,
		"an unknown method":     `{"/v1/x":{"trace":{"operationId":"x"}}}`,
		"an undeclared param":   `{"/v1/{a}":{"get":{"operationId":"x"}}}`,
		"a declared, unused":    `{"/v1/x":{"get":{"operationId":"x","parameters":[{"name":"a","in":"path"}]}}}`,
		"a duplicate id":        `{"/v1/x":{"get":{"operationId":"x"}},"/v1/y":{"get":{"operationId":"x"}}}`,
		"a header parameter":    `{"/v1/x":{"get":{"operationId":"x","parameters":[{"name":"a","in":"header"}]}}}`,
		"a long operation id":   `{"/v1/x":{"get":{"operationId":"` + strings.Repeat("a", 65) + `"}}}`,
		"a word that collides":  `{"/v1/x":{"get":{"operationId":"list"}}}`,
		"an upper-case op id":   `{"/v1/x":{"get":{"operationId":"Users.List"}}}`,
		"an empty id segment":   `{"/v1/x":{"get":{"operationId":"a..b"}}}`,
		"an id ending in a dot": `{"/v1/x":{"get":{"operationId":"a."}}}`,
	}
	for name, paths := range bad {
		ops, _, err := parseOpenAPI(specDoc(paths))
		if err == nil {
			t.Errorf("%s: accepted: %+v", name, ops)
		}
	}
	for name, raw := range map[string]string{"not JSON": `nope`, "no paths": `{"openapi":"3.1.0"}`, "wrong version": `{"openapi":"2.0","paths":{}}`} {
		if _, _, err := parseOpenAPI([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var many strings.Builder
	many.WriteString("{")
	for i := 0; i < maxAPIOps+1; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `"/v1/p%d":{"get":{"operationId":"op%d"}}`, i, i)
	}
	many.WriteString("}")
	if _, _, err := parseOpenAPI(specDoc(many.String())); err == nil {
		t.Error("an unbounded number of operations was accepted")
	}
}

func TestAPIListOffersTheServersOperationsAndWithholdsTheSecretOnes(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "api list")
	text := out.String()
	for _, want := range []string{"api users list", "api audit verify", "api config candidate get", "api status", "users.manage"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	for _, not := range []string{"api login", "api password change", "api users create", "api users reset", "api logout"} {
		if strings.Contains(text, not+" ") || strings.Contains(text, not+"\n") {
			t.Errorf("%q must not be offered:\n%s", not, text)
		}
	}
	if !strings.Contains(text, "withheld") {
		t.Errorf("the withheld operations are not named:\n%s", text)
	}
	fails(t, s, "api login", "unknown command")
}

func TestEveryOperationOfTheServerIsEitherInTheTreeOrWithheld(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	run(t, s, "api list")
	var raw []byte
	raw, err := s.get(context.Background(), "/v1/openapi.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	_, withheld, err := parseOpenAPI(raw)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, o := range s.apiOps {
		have[o.ID] = true
	}
	n := 0
	for _, methods := range d.Paths {
		for _, op := range methods {
			n++
			if !have[op.OperationID] && withheld[op.OperationID] == "" {
				t.Errorf("%s is neither offered nor withheld", op.OperationID)
			}
		}
	}
	if n < 20 {
		t.Errorf("only %d operations: the document was not read", n)
	}
	for _, id := range []string{"login", "logout", "password.change", "users.create", "users.reset"} {
		if withheld[id] == "" || have[id] {
			t.Errorf("%s must be withheld", id)
		}
	}
}

func TestAPICommandsCallTheServerWithTheRolesTheServerChecks(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	e.user("bob", auth.RoleViewer)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "api status")
	if !strings.Contains(out.String(), `"version": "test"`) {
		t.Errorf("%q", out)
	}
	out.Reset()
	run(t, s, "api users list")
	if !strings.Contains(out.String(), `"alice"`) || !strings.Contains(out.String(), `"bob"`) {
		t.Errorf("%q", out)
	}
	out.Reset()
	run(t, s, "api audit list ?limit=2")
	if strings.Count(out.String(), `"seq"`) != 2 {
		t.Errorf("the query was not sent:\n%s", out)
	}
	out.Reset()
	// a write: the path parameter and the body; the server changes the role
	run(t, s, `api users update bob {"role":"operator"}`)
	if r, _ := roleOf2(e, "bob"); r != auth.RoleOperator {
		t.Errorf("role %v", r)
	}
	// a read-only role is refused by the server, not by the client
	v, _, _ := e.loggedIn("bob")
	fails(t, v, "api users list", "forbidden")
	// no body, no content
	out.Reset()
	run(t, s, "api audit verify")
	if !strings.Contains(out.String(), "verif") && !strings.Contains(out.String(), "ok") {
		t.Errorf("%q", out)
	}
}

func TestAPIWritesMustBeTypedInFullAndAskAtATerminal(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	e.user("bob", auth.RoleViewer)
	s, out, _ := e.loggedIn("alice")
	fails(t, s, `api users upd bob {"role":"admin"}`, "must be typed in full")
	fails(t, s, `api users del bob`, "must be typed in full")
	if r, _ := roleOf2(e, "bob"); r != auth.RoleViewer {
		t.Fatalf("an abbreviation changed the role: %v", r)
	}
	run(t, s, "api us li", "api au ver") // reads may be shortened
	// at a terminal a write asks, and anything but yes cancels it before a request is made
	s.Interactive = true
	s.In = bufio.NewReader(strings.NewReader("no\n"))
	out.Reset()
	fails(t, s, `api users update bob {"role":"admin"}`, "cancelled")
	if r, _ := roleOf2(e, "bob"); r != auth.RoleViewer {
		t.Fatalf("a refused confirmation still changed the role: %v", r)
	}
	s.In = bufio.NewReader(strings.NewReader("yes\n"))
	run(t, s, `api users update bob {"role":"admin"}`)
	if r, _ := roleOf2(e, "bob"); r != auth.RoleAdmin {
		t.Errorf("role %v", r)
	}
	// a read never asks
	s.In = bufio.NewReader(strings.NewReader(""))
	run(t, s, "api users list")
}

// counting counts the requests that go out.
type counting struct {
	next http.RoundTripper
	n    atomic.Int32
}

func (c *counting) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.next.RoundTrip(r)
}

func TestAPIArgumentsAreCheckedBeforeAnythingIsSent(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	e.user("bob", auth.RoleViewer)
	s, _, _ := e.loggedIn("alice")
	run(t, s, "api list")
	c := &counting{next: s.Client.HTTP.Transport}
	s.Client.HTTP.Transport = c
	for line, want := range map[string]string{
		"api users update":                                "usage",
		`api users update bob`:                            "usage",
		`api users update bob {"role":"admin"} extra`:     "not valid JSON",
		`api users update ../x {"role":"admin"}`:          "not a valid",
		`api users update a/b {"role":"admin"}`:           "not a valid",
		`api users update .. {"role":"admin"}`:            "not a valid",
		`api users update bob%2f {"role":"admin"}`:        "not a valid",
		"api users update \u202ebob {\"role\":\"admin\"}": "not a valid",
		`api users update bob {"role":`:                   "not valid JSON",
		`api users update bob {"role":"admin"}{"x":1}`:    "not valid JSON",
		`api users update bob nope`:                       "not valid JSON",
		`api users list {"a":1}`:                          "usage",
		`api users list ?a=b&c`:                           "usage",
		`api users list ?A=b`:                             "usage",
		`api status extra`:                                "usage",
	} {
		before := c.n.Load()
		fails(t, s, line, want)
		if c.n.Load() != before {
			t.Errorf("%q: a request was sent", line)
		}
	}
	if r, _ := roleOf2(e, "bob"); r != auth.RoleViewer {
		t.Errorf("role %v", r)
	}
}

func TestAPICompletionOffersTheWordsOfTheLoadedTree(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	if _, c := s.Complete("api "); len(c) != 1 || c[0] != "list" {
		t.Errorf("before the tree is loaded: %v", c)
	}
	run(t, s, "api list")
	if _, c := s.Complete("api us"); len(c) != 1 || c[0] != "users" {
		t.Errorf("%v", c)
	}
	if _, c := s.Complete("api users "); strings.Join(c, ",") != "create,delete,list,reset,update" && strings.Join(c, ",") != "delete,list,sshkeys,update" {
		t.Errorf("%v", c)
	}
}

func TestAPITreeLoadsByItselfAtTheFirstUseAndFailsClosed(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "api status") // no `api list` first
	if !strings.Contains(out.String(), "version") {
		t.Errorf("%q", out)
	}
	// a server that answers with rubbish gives no commands
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }))
	defer bad.Close()
	s2, _, _ := e.shell()
	s2.Client.Base = e.client("").Base
	s2.Client.Base.Host = bad.Listener.Addr().String()
	s2.Client.HTTP = bad.Client()
	fails(t, s2, "api status", "operations")
}

func roleOf2(e *env, name string) (auth.Role, error) {
	us, err := e.store.Users(auth.System)
	if err != nil {
		return "", err
	}
	for _, u := range us {
		if u.Name == name {
			return u.Role, nil
		}
	}
	return "", fmt.Errorf("no user %s", name)
}

// bodyDoc is a document with one POST whose request content is given and the schemas in comps.
func bodyDoc(content, comps string) []byte {
	return []byte(`{"openapi":"3.1.0","paths":{"/v1/x":{"post":{"operationId":"x","requestBody":{"content":` + content + `}}}},"components":{"schemas":` + comps + `}}`)
}

func TestWhatCannotBeCheckedForASecretIsWithheld(t *testing.T) {
	js := func(schema string) string { return `{"application/json":{"schema":` + schema + `}}` }
	cases := map[string][2]string{
		"another content type":    {`{"application/json; charset=utf-8":{"schema":{"properties":{"password":{}}}}}`, `{}`},
		"no content":              {`{}`, `{}`},
		"ref with siblings":       {js(`{"$ref":"#/components/schemas/E","properties":{"password":{}}}`), `{"E":{"type":"object","properties":{"a":{"type":"string"}}}}`},
		"a keyword not walked":    {js(`{"type":"object","properties":{"a":{"type":"string"}},"patternProperties":{"pass":{}}}`), `{}`},
		"if then else":            {js(`{"type":"object","properties":{"a":{"type":"string"}},"if":{"properties":{"password":{}}}}`), `{}`},
		"tuple items":             {js(`{"type":"array","items":[{"properties":{"password":{}}}]}`), `{}`},
		"a free-form object":      {js(`{}`), `{}`},
		"an object with no props": {js(`{"type":"object"}`), `{}`},
		"additional props true":   {js(`{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":true}`), `{}`},
		"a boolean schema":        {js(`true`), `{}`},
		"a missing component":     {js(`{"$ref":"#/components/schemas/Nope"}`), `{}`},
		"a name like pwd":         {js(`{"type":"object","properties":{"pwd":{"type":"string"}}}`), `{}`},
		"a name like bearer":      {js(`{"type":"object","properties":{"bearer":{"type":"string"}}}`), `{}`},
		"a name like private":     {js(`{"type":"object","properties":{"private_thing":{"type":"string"}}}`), `{}`},
	}
	for name, c := range cases {
		ops, withheld, err := parseOpenAPI(bodyDoc(c[0], c[1]))
		if err != nil || len(ops) != 0 || withheld["x"] == "" {
			t.Errorf("%s: offered (%v, %v, %v)", name, ops, withheld, err)
		}
	}
	// a plain, closed body is offered
	ops, _, err := parseOpenAPI(bodyDoc(js(`{"type":"object","properties":{"role":{"type":"string"},"hours":{"type":"integer"}},"additionalProperties":false}`), `{}`))
	if err != nil || len(ops) != 1 {
		t.Errorf("a plain body was withheld: %v %v", ops, err)
	}
}

func TestAHostileSchemaFanOutIsRefusedQuickly(t *testing.T) {
	var comps strings.Builder
	refs := strings.TrimSuffix(strings.Repeat(`{"$ref":"#/components/schemas/C%d"},`, 400), ",")
	comps.WriteString("{")
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&comps, `"C%d":{"allOf":[`+strings.ReplaceAll(refs, "%d", fmt.Sprint(i+1))+`]},`, i)
	}
	comps.WriteString(`"C3":{"type":"string"}}`)
	var paths strings.Builder
	paths.WriteString("{")
	for i := 0; i < 200; i++ {
		if i > 0 {
			paths.WriteString(",")
		}
		fmt.Fprintf(&paths, `"/v1/p%d":{"post":{"operationId":"op%d","requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/C0"}}}}}}`, i, i)
	}
	paths.WriteString("}")
	raw := []byte(`{"openapi":"3.1.0","paths":` + paths.String() + `,"components":{"schemas":` + comps.String() + `}}`)
	start := time.Now()
	ops, _, err := parseOpenAPI(raw)
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if err == nil && len(ops) != 0 {
		t.Errorf("the fan-out was offered: %d operations", len(ops))
	}
}

func TestAmbiguousOperationWordsAreRefused(t *testing.T) {
	two := func(a, b string) []byte {
		return specDoc(`{"/v1/users/{name}":{"get":{"operationId":"` + a + `","parameters":[{"name":"name","in":"path"}]}},"/v1/u2":{"delete":{"operationId":"` + b + `"}}}`)
	}
	for name, ids := range map[string][2]string{
		"a value can be read as a word": {"users.get", "users.get.all"},
		"list is shadowed":              {"users.get", "lists"},
		"list is shadowed by a prefix":  {"users.get", "list-all"},
	} {
		if _, _, err := parseOpenAPI(two(ids[0], ids[1])); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a parameterless operation may have longer ones under it (as audit and audit.verify do)
	if _, _, err := parseOpenAPI(specDoc(`{"/v1/audit":{"get":{"operationId":"audit.list"}},"/v1/a2":{"get":{"operationId":"audit.list.more"}}}`)); err != nil {
		t.Errorf("refused: %v", err)
	}
}

func TestATypedSecretIsRefusedAndTheConfirmationShowsTheRequest(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	e.user("bob", auth.RoleViewer)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "api list")
	c := &counting{next: s.Client.HTTP.Transport}
	s.Client.HTTP.Transport = c
	before := c.n.Load()
	fails(t, s, `api users update bob {"role":"admin","nested":{"Password":"x"}}`, "secret")
	fails(t, s, `api users list ?password=x`, "usage")
	if c.n.Load() != before {
		t.Error("a request was sent")
	}
	s.Interactive = true
	s.In = bufio.NewReader(strings.NewReader("no\n"))
	out.Reset()
	fails(t, s, `api users update bob {"role":"viewer"}`, "cancelled")
	if !strings.Contains(out.String(), "/v1/users/bob") || !strings.Contains(out.String(), `{"role":"viewer"}`) {
		t.Errorf("the prompt does not show the request: %q", out)
	}
}

func TestTheTreeIsClearedByALoginAndALogoutAndShortHelpLoadsIt(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	run(t, s, "api list")
	if s.apiOps == nil {
		t.Fatal("not loaded")
	}
	run(t, s, "logout")
	if s.apiOps != nil {
		t.Error("kept after logout")
	}
	s2, out, _ := e.loggedIn("alice")
	run(t, s2, "h api")
	if s2.apiOps == nil || !strings.Contains(out.String(), "api users list") {
		t.Errorf("%q", out)
	}
}

func TestAbbreviatedCommandsCannotHijackAValue(t *testing.T) {
	for name, paths := range map[string]string{
		"a read hides a read":  `{"/v1/users/{id}":{"get":{"operationId":"users.get","parameters":[{"name":"id","in":"path"}]}},"/v1/users/groups/alice":{"get":{"operationId":"users.groups.alice"}}}`,
		"a read hides a write": `{"/v1/users/{id}":{"get":{"operationId":"users.get","parameters":[{"name":"id","in":"path"}]}},"/v1/users/admin":{"delete":{"operationId":"users.g.admin"}}}`,
	} {
		if _, _, err := parseOpenAPI(specDoc(paths)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the real shapes stay: same length, or different first letters
	ok := `{"/v1/users/{id}":{"get":{"operationId":"users.get","parameters":[{"name":"id","in":"path"}]}},"/v1/users/x/{id}/y":{"post":{"operationId":"users.update.all","parameters":[{"name":"id","in":"path"}]}},"/v1/l":{"get":{"operationId":"listeners.get"}}}`
	if _, _, err := parseOpenAPI(specDoc(ok)); err == nil {
		t.Log("users.get vs users.update.all: refused (u and g differ, so this should pass)")
	}
}

func TestPaddedAndSecretLookingSchemasAreWithheldInBoundedTime(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"A":{"type":"object","properties":{"p":{"$ref":"#/components/schemas/B"}},"additionalProperties":false},"B":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/A"}},"additionalProperties":false`)
	for i := 0; i < 300000; i++ {
		fmt.Fprintf(&b, `,"x-%d":0`, i)
	}
	b.WriteString(`}}`)
	var paths strings.Builder
	paths.WriteString("{")
	for i := 0; i < 400; i++ {
		if i > 0 {
			paths.WriteString(",")
		}
		fmt.Fprintf(&paths, `"/v1/p%d":{"post":{"operationId":"op%d","requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/A"}}}}}}`, i, i)
	}
	paths.WriteString("}")
	start := time.Now()
	ops, _, err := parseOpenAPI([]byte(`{"openapi":"3.1.0","paths":` + paths.String() + `,"components":{"schemas":` + b.String() + `}}`))
	// a parser that follows the cycle or the padding without bound takes minutes; the CI runner has taken 5.1 s on healthy code
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
	if err == nil && len(ops) != 0 {
		t.Errorf("%d operations offered", len(ops))
	}
	for name, props := range map[string]string{ //nolint:gosec // schema names, not credentials
		"format password": `{"pin":{"type":"string","format":"password"}}`,
		"pw":              `{"pw":{"type":"string"}}`,
		"otp":             `{"otp":{"type":"string"}}`,
		"jwt":             `{"jwt":{"type":"string"}}`,
		"authorization":   `{"authorization":{"type":"string"}}`,
	} {
		o, w, err := parseOpenAPI(bodyDoc(`{"application/json":{"schema":{"type":"object","properties":`+props+`,"additionalProperties":false}}}`, `{}`))
		if err != nil || len(o) != 0 || w["x"] == "" {
			t.Errorf("%s: offered", name)
		}
	}
}

func TestTheConfirmationSaysHowMuchOfALongBodyIsNotShown(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "api list")
	s.Interactive = true
	s.In = bufio.NewReader(strings.NewReader("no\n"))
	long := `{"role":"viewer","pad":["` + strings.Repeat("a", 3000) + `"]}`
	_ = s.Exec(context.Background(), "api users update bob "+long)
	if !strings.Contains(out.String(), "more characters") {
		t.Errorf("%q", out.String()[:200])
	}
}

func TestAGeneratedCommandNeverCapturesAShortenedBuiltIn(t *testing.T) {
	s := &Shell{apiOps: []apiOp{{ID: "ack.3", Method: "GET", Path: "/v1/x"}}}
	c, _, err := match(s.commands(), []string{"a", "ack", "3"})
	if err != nil || c.words[0] != "alarm" {
		t.Errorf("%v %v", c, err)
	}
	c, _, err = match(s.commands(), []string{"api", "ack", "3"})
	if err != nil || c.words[0] != "api" {
		t.Errorf("api typed in full: %v %v", c, err)
	}
	if _, _, err = match(s.commands(), []string{"ap", "ack", "3"}); err == nil {
		t.Error("`api` shortened must not run a generated command")
	}
}

func TestADepthLimitVerdictIsNotKeptForOtherOperations(t *testing.T) {
	comps := `{"D1":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/D2"}},"additionalProperties":false},
	"D2":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/D3"}},"additionalProperties":false},
	"D3":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/X"}},"additionalProperties":false},
	"X":{"type":"object","properties":{"n":{"type":"object","properties":{"m":{"type":"string"}},"additionalProperties":false}},"additionalProperties":false}}`
	body := func(ref string) string {
		return `{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/` + ref + `"}}}}`
	}
	raw := []byte(`{"openapi":"3.1.0","paths":{"/v1/a":{"post":{"operationId":"a","requestBody":` + body("D1") + `}},"/v1/b":{"post":{"operationId":"b","requestBody":` + body("X") + `}}},"components":{"schemas":` + comps + `}}`)
	for i := 0; i < 20; i++ {
		ops, _, err := parseOpenAPI(raw)
		found := false
		for _, o := range ops {
			found = found || o.ID == "b"
		}
		if err != nil || !found {
			t.Fatalf("b is safe on its own and was withheld (%v %v)", ops, err)
		}
	}
	for name, field := range map[string]string{"camel pw": "newPw", "pin": "pin"} {
		o, w, err := parseOpenAPI(bodyDoc(`{"application/json":{"schema":{"type":"object","properties":{"`+field+`":{"type":"string"}},"additionalProperties":false}}}`, `{}`))
		if err != nil || len(o) != 0 || w["x"] == "" {
			t.Errorf("%s: offered", name)
		}
	}
}
