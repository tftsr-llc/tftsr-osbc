// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

type oidcEnv struct {
	idp *fakeIdP
	s   OIDCSettings
	dir string
	c   *oidcClient
}

const testRedirect = "https://sbc.example.com:8443/v1/sso/oidc/callback"

func newOIDCEnv(t *testing.T) *oidcEnv {
	t.Helper()
	dir := secretDir(t)
	pki := newPKI(t, dir)
	idp := newFakeIdP(t, pki)
	sec := writeFile(t, dir, "client.secret", idp.secret+"\n", 0o600)
	s := OIDCSettings{Enabled: true, Name: "Keycloak", Issuer: idp.issuer(), ClientID: idp.clientID, ClientSecretFile: sec, RedirectURL: testRedirect, CAFile: pki.caFile,
		RolesClaim: "groups", RoleMap: map[string]string{"osbc-admins": "admin", "osbc-ops": "operator", "osbc-view": "viewer"}}.withDefaults()
	e := &oidcEnv{idp: idp, s: s, dir: dir}
	e.c = e.client(t)
	return e
}

func (e *oidcEnv) client(t *testing.T) *oidcClient {
	t.Helper()
	c, err := newOIDCClient(e.s, e.dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// flow does the whole round trip and returns the state and binding used.
func (e *oidcEnv) flow(t *testing.T) (Identity, error) {
	t.Helper()
	authURL, binding, err := e.c.begin(context.Background())
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	u, _ := url.Parse(authURL)
	code := e.idp.authorize(t, authURL)
	return e.c.complete(context.Background(), u.Query().Get("state"), code, binding)
}

func TestOIDCLoginMapsTheClaimToARole(t *testing.T) {
	for _, alg := range []string{"RS256", "ES256"} {
		e := newOIDCEnv(t)
		e.idp.alg = alg
		if alg == "ES256" {
			e.idp.kid = "ec1"
		}
		id, err := e.flow(t)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if id.Realm != "oidc" || !strings.HasPrefix(id.Name, "oidc:alice.") || len(id.Name) != len("oidc:alice.")+7 || id.Role != auth.RoleAdmin || !strings.Contains(id.RoleSource, "osbc-admins") {
			t.Errorf("%s: %+v", alg, id)
		}
		if got := e.idp.lastAuth; !strings.HasPrefix(got, "Basic ") {
			t.Errorf("the client secret was not sent as Basic authentication: %q", got)
		}
		if e.idp.lastForm.Get("client_secret") != "" {
			t.Error("the secret is in the body")
		}
	}
}

func TestOIDCRolesComeFromANestedClaimAndTheBestRoleWins(t *testing.T) {
	e := newOIDCEnv(t)
	e.s.RolesClaim = "realm_access.roles"
	e.c = e.client(t)
	e.idp.mutate = func(c map[string]any) {
		c["realm_access"] = map[string]any{"roles": []any{"osbc-view", "osbc-ops", "unrelated"}}
	}
	id, err := e.flow(t)
	if err != nil || id.Role != auth.RoleOperator {
		t.Errorf("%+v %v", id, err)
	}
	e.idp.mutate = func(c map[string]any) { c["groups"] = "osbc-view" } // one value, not a list
	e.s.RolesClaim = "groups"
	e.c = e.client(t)
	if id, err = e.flow(t); err != nil || id.Role != auth.RoleViewer {
		t.Errorf("%+v %v", id, err)
	}
}

func TestOIDCAUserWithNoMappedValueHasNoAccess(t *testing.T) {
	e := newOIDCEnv(t)
	for _, v := range []any{[]string{"other"}, []string{}, nil, 5, map[string]any{"a": "b"}} {
		e.idp.mutate = func(c map[string]any) { c["groups"] = v }
		if _, err := e.flow(t); !errors.Is(err, ErrNoRole) {
			t.Errorf("groups %v: %v", v, err)
		}
	}
	e.idp.mutate = func(c map[string]any) { delete(c, "groups") }
	if _, err := e.flow(t); !errors.Is(err, ErrNoRole) {
		t.Errorf("no claim: %v", err)
	}
}

func TestOIDCTheAuthorizationRequestHasStateNonceAndPKCE(t *testing.T) {
	e := newOIDCEnv(t)
	a1, b1, err := e.c.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a2, b2, _ := e.c.begin(context.Background())
	u1, _ := url.Parse(a1)
	u2, _ := url.Parse(a2)
	for _, k := range []string{"state", "nonce", "code_challenge"} {
		if u1.Query().Get(k) == u2.Query().Get(k) || len(u1.Query().Get(k)) < 40 {
			t.Errorf("%s repeats or is short", k)
		}
	}
	if b1 == b2 || len(b1) < 40 {
		t.Error("the browser binding repeats or is short")
	}
	q := u1.Query()
	if q.Get("redirect_uri") != testRedirect || q.Get("scope") != "openid profile email" || q.Get("code_challenge_method") != "S256" {
		t.Errorf("%v", q)
	}
}

func TestOIDCAStateWorksOnceAndOnlyInTheBrowserThatStartedIt(t *testing.T) {
	e := newOIDCEnv(t)
	authURL, binding, _ := e.c.begin(context.Background())
	state := mustQuery(authURL, "state")
	code := e.idp.authorize(t, authURL)
	if _, err := e.c.complete(context.Background(), state, code, "someone-else"); !errors.Is(err, ErrDenied) {
		t.Errorf("another browser: %v", err)
	}
	if _, err := e.c.complete(context.Background(), state, code, binding); !errors.Is(err, ErrDenied) {
		t.Errorf("a state that failed once is spent: %v", err)
	}
	authURL, binding, _ = e.c.begin(context.Background())
	state = mustQuery(authURL, "state")
	code = e.idp.authorize(t, authURL)
	if _, err := e.c.complete(context.Background(), state, code, binding); err != nil {
		t.Fatal(err)
	}
	code2 := e.idp.authorize(t, authURL)
	if _, err := e.c.complete(context.Background(), state, code2, binding); !errors.Is(err, ErrDenied) {
		t.Errorf("a replayed state: %v", err)
	}
	if _, err := e.c.complete(context.Background(), "nonsense", code, binding); !errors.Is(err, ErrDenied) {
		t.Errorf("an unknown state: %v", err)
	}
	if _, err := e.c.complete(context.Background(), state, "", binding); !errors.Is(err, ErrDenied) {
		t.Errorf("no code: %v", err)
	}
}

func TestOIDCAStateExpires(t *testing.T) {
	e := newOIDCEnv(t)
	now := time.Now()
	c, _ := newOIDCClient(e.s, e.dir, func() time.Time { return now })
	e.c = c
	authURL, binding, _ := c.begin(context.Background())
	code := e.idp.authorize(t, authURL)
	now = now.Add(11 * time.Minute)
	if _, err := c.complete(context.Background(), mustQuery(authURL, "state"), code, binding); !errors.Is(err, ErrDenied) {
		t.Errorf("an old state: %v", err)
	}
}

func mustQuery(raw, k string) string {
	u, _ := url.Parse(raw)
	return u.Query().Get(k)
}

func TestOIDCTokensThatMustBeRefused(t *testing.T) {
	e := newOIDCEnv(t)
	now := time.Now().Unix()
	cases := map[string]func(){
		"bad signature":            func() { e.idp.badSig = true },
		"signed by a stranger":     func() { e.idp.signRSA = rsaKey2 },
		"alg none":                 func() { e.idp.alg = "none" },
		"alg HS256":                func() { e.idp.alg = "HS256" },
		"unknown kid":              func() { e.idp.kid = "nope" },
		"wrong issuer":             func() { e.idp.mutate = func(c map[string]any) { c["iss"] = "https://evil.example" } },
		"issuer with slash":        func() { e.idp.mutate = func(c map[string]any) { c["iss"] = e.idp.issuer() + "/" } },
		"wrong audience":           func() { e.idp.mutate = func(c map[string]any) { c["aud"] = "other-client" } },
		"audience list without us": func() { e.idp.mutate = func(c map[string]any) { c["aud"] = []string{"a", "b"} } },
		"two audiences, no azp":    func() { e.idp.mutate = func(c map[string]any) { c["aud"] = []string{e.idp.clientID, "b"} } },
		"azp of another client":    func() { e.idp.mutate = func(c map[string]any) { c["azp"] = "other" } },
		"wrong nonce":              func() { e.idp.mutate = func(c map[string]any) { c["nonce"] = "n" } },
		"no nonce":                 func() { e.idp.mutate = func(c map[string]any) { delete(c, "nonce") } },
		"expired":                  func() { e.idp.mutate = func(c map[string]any) { c["exp"] = now - 3600 } },
		"no exp":                   func() { e.idp.mutate = func(c map[string]any) { delete(c, "exp") } },
		"not yet valid":            func() { e.idp.mutate = func(c map[string]any) { c["nbf"] = now + 3600 } },
		"issued in the future":     func() { e.idp.mutate = func(c map[string]any) { c["iat"] = now + 3600 } },
		"no subject":               func() { e.idp.mutate = func(c map[string]any) { delete(c, "sub") } },
		"exp as text":              func() { e.idp.mutate = func(c map[string]any) { c["exp"] = "9999999999" } },
		"unusable name":            func() { e.idp.mutate = func(c map[string]any) { c["preferred_username"] = "a b\n<script>" } },
	}
	for name, setup := range cases {
		e.idp.alg, e.idp.kid, e.idp.signRSA, e.idp.badSig, e.idp.mutate = "RS256", "rsa1", rsaKey1, false, nil
		setup()
		if id, err := e.flow(t); err == nil || errors.Is(err, ErrNoRole) && name != "unusable name" {
			t.Errorf("%s: was accepted (%+v, %v)", name, id, err)
		}
	}
}

func TestOIDCAnAzpThatIsUsAndTwoAudiencesIsFine(t *testing.T) {
	e := newOIDCEnv(t)
	e.idp.mutate = func(c map[string]any) { c["aud"] = []string{e.idp.clientID, "b"}; c["azp"] = e.idp.clientID }
	if _, err := e.flow(t); err != nil {
		t.Error(err)
	}
	e.idp.mutate = func(c map[string]any) { c["iat"] = time.Now().Unix() + 30 } // a clock a little fast is within the skew
	if _, err := e.flow(t); err != nil {
		t.Error(err)
	}
}

func TestOIDCAKeyThatRotatedIsFetchedOnce(t *testing.T) {
	e := newOIDCEnv(t)
	if _, err := e.flow(t); err != nil {
		t.Fatal(err)
	}
	calls := e.idp.jwksCalls
	e.idp.setKeys(rsaKey2.PublicKey, "rsa2") // the provider rotates
	e.idp.signRSA, e.idp.kid = rsaKey2, "rsa2"
	if _, err := e.flow(t); err != nil {
		t.Fatalf("after a rotation: %v", err)
	}
	if e.idp.jwksCalls != calls+1 {
		t.Errorf("the keys were fetched %d times", e.idp.jwksCalls-calls)
	}
	e.idp.kid = "never"
	for i := 0; i < 5; i++ {
		_, _ = e.flow(t)
	}
	if e.idp.jwksCalls > calls+2 {
		t.Errorf("a token with an unknown key made %d fetches of the key set", e.idp.jwksCalls-calls)
	}
}

func TestOIDCWithoutTheCAFileTheProviderIsNotTrusted(t *testing.T) {
	e := newOIDCEnv(t)
	e.s.CAFile = ""
	c := e.client(t)
	if _, _, err := c.begin(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("an untrusted certificate: %v", err)
	}
	if e.idp.tokenCalls != 0 {
		t.Error("the provider was used")
	}
}

func TestOIDCDiscoveryMustNameTheConfiguredIssuerAndHTTPS(t *testing.T) {
	for name, mod := range map[string]func(m map[string]any){
		"another issuer":   func(m map[string]any) { m["issuer"] = "https://evil.example" },
		"http token":       func(m map[string]any) { m["token_endpoint"] = "http://127.0.0.1/token" },
		"http jwks":        func(m map[string]any) { m["jwks_uri"] = "http://127.0.0.1/jwks" },
		"no authorization": func(m map[string]any) { delete(m, "authorization_endpoint") },
		"token with auth":  func(m map[string]any) { m["token_endpoint"] = "https://user:pw@127.0.0.1/token" },
	} {
		e := newOIDCEnv(t)
		e.idp.discoMutate = mod
		if _, _, err := e.c.begin(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOIDCAnOversizedAnswerIsRefused(t *testing.T) {
	e := newOIDCEnv(t)
	e.idp.tokenBody = func() []byte { return []byte(`{"id_token":"` + strings.Repeat("A", 3<<20) + `"}`) }
	if _, err := e.flow(t); err == nil {
		t.Error("an oversized token answer was taken")
	}
	e.idp.tokenBody = func() []byte { return []byte(`not json`) }
	if _, err := e.flow(t); err == nil {
		t.Error("a token answer that is not JSON was taken")
	}
	e.idp.tokenBody = func() []byte { return []byte(`{"access_token":"x"}`) }
	if _, err := e.flow(t); err == nil {
		t.Error("an answer with no id_token was taken")
	}
}

func TestOIDCTheSecretFileIsChecked(t *testing.T) {
	e := newOIDCEnv(t)
	e.s.ClientSecretFile = writeFile(t, e.dir, "open", "client-secret", 0o644)
	if _, err := newOIDCClient(e.s, e.dir, time.Now); err == nil {
		t.Error("a secret file open to others was read")
	}
	e.s.ClientSecretFile = "/etc/passwd"
	if _, err := newOIDCClient(e.s, e.dir, time.Now); err == nil {
		t.Error("a file outside the directory was read")
	}
}

func TestOIDCTheNumberOfStartedLoginsIsBounded(t *testing.T) {
	e := newOIDCEnv(t)
	first, b1, _ := e.c.begin(context.Background())
	for i := 0; i < maxPending+10; i++ {
		if _, _, err := e.c.begin(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.c.pendingCount(); n > maxPending {
		t.Errorf("%d logins are waiting", n)
	}
	code := e.idp.authorize(t, first)
	if _, err := e.c.complete(context.Background(), mustQuery(first, "state"), code, b1); !errors.Is(err, ErrDenied) {
		t.Errorf("the oldest was kept: %v", err)
	}
}

func TestOIDCCheckFetchesTheDiscoveryAndTheKeys(t *testing.T) {
	e := newOIDCEnv(t)
	if err := e.c.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.idp.jwksCalls != 1 {
		t.Errorf("keys fetched %d times", e.idp.jwksCalls)
	}
	e.s.CAFile = ""
	if err := e.client(t).check(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("%v", err)
	}
}
