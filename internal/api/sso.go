// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/sso"
)

// SSO is what the sign-in routes need of single sign-on (docs/SSO.md): internal/sso's Manager.
type SSO interface {
	Providers() []sso.Provider
	OIDCBegin(ctx context.Context) (authURL, binding string, err error)
	OIDCComplete(ctx context.Context, state, code, binding string) (sso.Identity, error)
	LDAPLogin(ctx context.Context, username, password string) (sso.Identity, error)
	Test(ctx context.Context, provider string) error
	IssueCode(id sso.Identity) (string, error)
	Redeem(code string) (sso.Identity, bool)
	Settings() sso.Settings
	SecretDir() string
	SetSettings(s sso.Settings) error
}

// Redirect is a response that sends the browser on (302), with cookies to set. The address never carries a session token: the sign-in by a
// provider ends at the web interface with a one-time code, which the page trades for the token with a POST.
type Redirect struct {
	Location string
	Cookies  []*http.Cookie
}

// ProvidersResponse lists the sign-ins the login page offers besides the local one.
type ProvidersResponse struct {
	Providers []sso.Provider `json:"providers"`
}

// ExchangeRequest trades a one-time code for a session.
type ExchangeRequest struct {
	Code string `json:"code"`
}

// SSOSettingsRequest is the body of PUT /v1/sso/settings. The secrets are not in it: it names the files that hold them.
type SSOSettingsRequest struct {
	OIDC sso.OIDCSettings `json:"oidc"`
	LDAP sso.LDAPSettings `json:"ldap"`
}

// SSOSettingsResponse is the settings, and the directory the files they name must be in.
type SSOSettingsResponse struct {
	OIDC      sso.OIDCSettings `json:"oidc"`
	LDAP      sso.LDAPSettings `json:"ldap"`
	SecretDir string           `json:"secret_dir"`
}

// SSOTestRequest names the provider to try.
type SSOTestRequest struct {
	Provider string `json:"provider"`
}

// SSOTestResponse is what the try found. Nobody is logged in by it.
type SSOTestResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

const (
	ssoCookie    = "osbc_sso"
	ssoCookieAge = 10 * 60
	maxCallback  = 4096
)

func (s *Server) ssoRoutes() []Route {
	perm := auth.PermSSOManage
	return []Route{
		{Method: http.MethodGet, Path: "/v1/sso/providers", OperationID: "sso.providers", Summary: "Which sign-ins besides the local one are on (names for the login page); no login",
			Auth: AuthNone, Response: ProvidersResponse{}, Handler: s.ssoProviders},
		{Method: http.MethodGet, Path: "/v1/sso/oidc/start", OperationID: "sso.oidc.start", Summary: "Start an OpenID Connect sign-in: the browser is sent to the provider (302) with a cookie that ties the sign-in to it; no login",
			Auth: AuthNone, Status: http.StatusFound, Handler: s.oidcStart},
		{Method: http.MethodGet, Path: "/v1/sso/oidc/callback", OperationID: "sso.oidc.callback", Summary: "Where the provider sends the browser back (query: state, code): the browser is sent on (302) to the web interface with a one-time code in the fragment, or with a short reason; no login",
			Auth: AuthNone, Status: http.StatusFound, Audited: true, Handler: s.oidcCallback},
		{Method: http.MethodPost, Path: "/v1/sso/exchange", OperationID: "sso.exchange", Summary: "Trade the one-time code of an OpenID Connect sign-in for a session token (the code works once, for 60 seconds)",
			Auth: AuthNone, Request: ExchangeRequest{}, Response: LoginResponse{}, Audited: true, Handler: s.ssoExchange},
		{Method: http.MethodPost, Path: "/v1/sso/ldap/login", OperationID: "sso.ldap.login", Summary: "Log in with a directory (LDAP/AD) user name and password and get a session token",
			Auth: AuthNone, Request: LoginRequest{}, Response: LoginResponse{}, Audited: true, Handler: s.ldapLogin},
		{Method: http.MethodGet, Path: "/v1/sso/settings", OperationID: "sso.settings.get", Summary: "The single sign-on settings (the secrets are files: only their names are here)",
			Auth: AuthPermission, Permission: perm, Response: SSOSettingsResponse{}, Audited: true, Handler: s.ssoSettingsGet},
		{Method: http.MethodPut, Path: "/v1/sso/settings", OperationID: "sso.settings.set", Summary: "Replace the single sign-on settings; the sessions of single sign-on end",
			Auth: AuthPermission, Permission: perm, Request: SSOSettingsRequest{}, Response: SSOSettingsResponse{}, Audited: true, Handler: s.ssoSettingsSet},
		{Method: http.MethodPost, Path: "/v1/sso/test", OperationID: "sso.test", Summary: "Try a provider (oidc: the discovery document and the keys; ldap: the connection, the certificate and the service account) without logging anybody in",
			Auth: AuthPermission, Permission: perm, Request: SSOTestRequest{}, Response: SSOTestResponse{}, Audited: true, Handler: s.ssoTest},
	}
}

func notAvailable() error {
	return errf(http.StatusNotFound, "not_available", "single sign-on is not set up on this host")
}

func (s *Server) ssoProviders(*Call) (any, error) {
	out := ProvidersResponse{Providers: []sso.Provider{}}
	if s.deps.SSO != nil {
		out.Providers = append(out.Providers, s.deps.SSO.Providers()...)
	}
	return out, nil
}

// ssoReason is the short word the web interface is sent back with: it says what the page may say, and no more.
func (s *Server) ssoReason(err error) string {
	switch {
	case errors.Is(err, sso.ErrDisabled):
		return "disabled"
	case errors.Is(err, sso.ErrNoRole):
		return "no_role"
	case errors.Is(err, sso.ErrUnavailable):
		s.deps.Logf("api: sso: %v", err)
		return "unavailable"
	case errors.Is(err, sso.ErrDenied):
		return "denied"
	}
	s.deps.Logf("api: sso: %v", err)
	return "failed"
}

func back(reason string, cookies ...*http.Cookie) Redirect {
	return Redirect{Location: "/#sso_error=" + reason, Cookies: cookies}
}

func (s *Server) oidcStart(c *Call) (any, error) {
	if s.deps.SSO == nil {
		return back("disabled"), nil
	}
	if _, ok := s.takeWrite("sso-start:" + c.Source); !ok {
		return back("busy"), nil
	}
	authURL, binding, err := s.deps.SSO.OIDCBegin(c.R.Context())
	if err != nil {
		return back(s.ssoReason(err)), nil //nolint:nilerr // a browser is being sent on: the answer is a redirect with a reason, not an error body
	}
	if u, perr := url.Parse(authURL); perr != nil || u.Scheme != "https" || u.Host == "" {
		s.deps.Logf("api: sso: the authorization address is not https")
		return back("failed"), nil //nolint:nilerr // a browser is being sent on: the answer is a redirect with a reason, not an error body
	}
	return Redirect{Location: authURL, Cookies: []*http.Cookie{{Name: ssoCookie, Value: binding, Path: "/v1/sso/oidc", MaxAge: ssoCookieAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}}}, nil
}

func clearCookie() *http.Cookie {
	return &http.Cookie{Name: ssoCookie, Value: "", Path: "/v1/sso/oidc", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
}

func (s *Server) oidcCallback(c *Call) (any, error) {
	c.Target("session")
	fail := func(reason string) (any, error) {
		c.Fail(reason)
		return back(reason, clearCookie()), nil
	}
	if s.deps.SSO == nil {
		return fail("disabled")
	}
	if len(c.R.URL.RawQuery) > maxCallback {
		return fail("denied")
	}
	q := c.R.URL.Query()
	ck, cerr := c.R.Cookie(ssoCookie)
	if cerr != nil || len(q["state"]) != 1 || len(q["code"]) != 1 || len(q["error"]) != 0 || ck.Value == "" || q.Get("state") == "" || q.Get("code") == "" {
		if e := q.Get("error"); e != "" {
			c.Note("provider_error", audit.SafeText(e, 40))
		}
		return fail("denied")
	}
	id, err := s.deps.SSO.OIDCComplete(c.R.Context(), q.Get("state"), q.Get("code"), ck.Value)
	if err != nil {
		return fail(s.ssoReason(err))
	}
	code, err := s.deps.SSO.IssueCode(id)
	if err != nil {
		return fail(s.ssoReason(err))
	}
	c.Actor(id.Name)
	c.role = string(id.Role)
	c.Note("role_source", audit.SafeText(id.RoleSource, 120))
	return Redirect{Location: "/#sso=" + code, Cookies: []*http.Cookie{clearCookie()}}, nil
}

func (s *Server) sessionResponse(p auth.Principal, tok string) LoginResponse {
	return LoginResponse{Token: tok, Expires: s.deps.Now().UTC().Add(auth.SessionTTL), Role: p.Role, MustChangePassword: false}
}

func (s *Server) ssoExchange(c *Call) (any, error) {
	req := c.Body.(*ExchangeRequest)
	c.Target("session")
	if s.deps.SSO == nil {
		return nil, errf(http.StatusUnauthorized, "invalid_code", "the code is not valid, or was used, or is too old")
	}
	id, ok := s.deps.SSO.Redeem(req.Code)
	if !ok {
		return nil, errf(http.StatusUnauthorized, "invalid_code", "the code is not valid, or was used, or is too old")
	}
	p, tok, err := s.deps.Auth.StartExternal(auth.External{Name: id.Name, Realm: id.Realm, Role: id.Role, RoleSource: id.RoleSource})
	if err != nil {
		return nil, err
	}
	c.Actor(p.Name)
	c.role = string(p.Role)
	c.Note("realm", p.Realm)
	return s.sessionResponse(p, tok), nil
}

var errSSODisabled = errors.New("disabled")

func (s *Server) ldapLogin(c *Call) (any, error) {
	req := c.Body.(*LoginRequest)
	if s.deps.SSO == nil {
		return nil, notAvailable()
	}
	c.Target("session")
	// whoever fails to log in is named by a stand-in, never as typed: a name may be a password in the wrong box
	c.Actor(s.deps.Audit.Unknown("ldap|" + req.Username))
	c.Note("realm", "ldap")
	// a directory ignores spaces around and between words: one name, one count (and one filter value)
	user := strings.Join(strings.Fields(req.Username), " ")
	if user == "" || len(user) > 256 {
		return nil, auth.ErrInvalidCredentials
	}
	p, tok, err := s.deps.Auth.LoginExternal("ldap:"+user, c.Source, func() (auth.External, error) {
		id, err := s.deps.SSO.LDAPLogin(c.R.Context(), user, req.Password)
		switch {
		case err == nil:
			return auth.External{Name: id.Name, Realm: id.Realm, Role: id.Role, RoleSource: id.RoleSource}, nil
		case errors.Is(err, sso.ErrDisabled):
			return auth.External{}, fmt.Errorf("%w: %w", auth.ErrExternalUnavailable, errSSODisabled)
		case errors.Is(err, sso.ErrNoRole):
			return auth.External{}, errf(http.StatusForbidden, "no_role", "you are signed in at the directory but no group of yours is given a role here")
		case errors.Is(err, sso.ErrDenied):
			return auth.External{}, auth.ErrInvalidCredentials
		}
		s.deps.Logf("api: ldap login: %v", err)
		return auth.External{}, auth.ErrExternalUnavailable
	})
	switch {
	case errors.Is(err, errSSODisabled):
		return nil, notAvailable()
	case errors.Is(err, auth.ErrExternalUnavailable):
		return nil, errf(http.StatusServiceUnavailable, "sso_unavailable", "the directory could not be used: sign in with a local account, or try again later")
	case err != nil:
		return nil, err
	}
	c.Actor(p.Name)
	c.role = string(p.Role)
	return s.sessionResponse(p, tok), nil
}

func (s *Server) settingsResponse() SSOSettingsResponse {
	cur := s.deps.SSO.Settings()
	return SSOSettingsResponse{OIDC: cur.OIDC, LDAP: cur.LDAP, SecretDir: s.deps.SSO.SecretDir()}
}

func (s *Server) ssoSettingsGet(c *Call) (any, error) {
	if s.deps.SSO == nil {
		return nil, notAvailable()
	}
	c.Target("sso")
	return s.settingsResponse(), nil
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func (s *Server) ssoSettingsSet(c *Call) (any, error) {
	if s.deps.SSO == nil {
		return nil, notAvailable()
	}
	req := c.Body.(*SSOSettingsRequest)
	c.Target("sso")
	c.Note("oidc", onOff(req.OIDC.Enabled))
	c.Note("ldap", onOff(req.LDAP.Enabled))
	// what grants access is in the record: a digest of the whole settings, and the groups that map to admin
	if b, err := json.Marshal(req); err == nil {
		sum := sha256.Sum256(b)
		c.Note("digest", hex.EncodeToString(sum[:6]))
	}
	var admins []string
	for _, m := range []map[string]string{req.OIDC.RoleMap, req.LDAP.RoleMap} {
		for k, v := range m {
			if v == string(auth.RoleAdmin) {
				admins = append(admins, k)
			}
		}
	}
	sort.Strings(admins)
	c.Note("admin_groups", audit.SafeText(strings.Join(admins, "; "), 200))
	c.Note("issuer", audit.SafeText(req.OIDC.Issuer, 100))
	c.Note("ldap_url", audit.SafeText(req.LDAP.URL, 100))
	if err := s.deps.SSO.SetSettings(sso.Settings{OIDC: req.OIDC, LDAP: req.LDAP}); err != nil {
		var se *sso.SettingsError
		if errors.As(err, &se) {
			return nil, errf(http.StatusBadRequest, "invalid", "%s", cleanMessage(strings.TrimPrefix(se.Msg, "sso: "), maxMessage))
		}
		s.deps.Logf("api: sso settings: %v", err)
		return nil, errf(http.StatusInternalServerError, "failed", "the settings could not be saved")
	}
	s.deps.Auth.EndExternalSessions()
	return s.settingsResponse(), nil
}

func (s *Server) ssoTest(c *Call) (any, error) {
	if s.deps.SSO == nil {
		return nil, notAvailable()
	}
	req := c.Body.(*SSOTestRequest)
	if req.Provider != "oidc" && req.Provider != "ldap" {
		return nil, errf(http.StatusBadRequest, "invalid", "the provider is oidc or ldap")
	}
	c.Target(req.Provider)
	ctx, cancel := context.WithTimeout(c.R.Context(), 60*time.Second)
	defer cancel()
	if err := s.deps.SSO.Test(ctx, req.Provider); err != nil {
		c.Note("result", "failed")
		msg := cleanMessage(strings.TrimPrefix(err.Error(), "sso: "), 300)
		if errors.Is(err, sso.ErrDisabled) {
			msg = "that sign-in is not enabled: save the settings with it enabled first"
		}
		return SSOTestResponse{OK: false, Message: msg}, nil
	}
	c.Note("result", "ok")
	return SSOTestResponse{OK: true, Message: "the provider answered as expected"}, nil
}
