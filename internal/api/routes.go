// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// Request and response bodies.

// LoginRequest is the body of POST /v1/login.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// LoginResponse is what a login returns: the token is shown once.
type LoginResponse struct {
	Token              string    `json:"token"`
	Expires            time.Time `json:"expires"`
	Role               auth.Role `json:"role"`
	MustChangePassword bool      `json:"must_change_password"`
}

// MeResponse says who the token is.
type MeResponse struct {
	Name               string            `json:"name"`
	Role               auth.Role         `json:"role"`
	Kind               string            `json:"kind"`
	MustChangePassword bool              `json:"must_change_password"`
	Permissions        []auth.Permission `json:"permissions"`
	// Realm is "oidc" or "ldap" for a user who signed in through single sign-on, and absent for a local user.
	Realm string `json:"realm,omitempty"`
}

// PasswordRequest is the body of POST /v1/password.
type PasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

// PasswordResponse carries the session that replaces the ones the change ended.
type PasswordResponse struct {
	Token   string    `json:"token"`
	Expires time.Time `json:"expires"`
}

// UserCreateRequest is the body of POST /v1/users: the user must change the password at the first login.
type UserCreateRequest struct {
	Name     string    `json:"name"`
	Role     auth.Role `json:"role"`
	Password string    `json:"password"`
}

// UserPatchRequest is the body of PATCH /v1/users/{name}.
type UserPatchRequest struct {
	Role auth.Role `json:"role"`
}

// UserResetRequest is the body of POST /v1/users/{name}/reset.
type UserResetRequest struct {
	Password string `json:"password"`
}

// UsersResponse lists the users.
type UsersResponse struct {
	Users []auth.UserInfo `json:"users"`
	// External are the users of single sign-on seen since the service started (they are not in the user store: their role comes from the provider).
	External []auth.ExternalInfo `json:"external"`
	// SSHKeys is how many SSH keys for the console a user has; a user with none is not in it.
	SSHKeys map[string]int `json:"ssh_keys"`
}

// TokenCreateRequest is the body of POST /v1/tokens. Owner defaults to the caller.
type TokenCreateRequest struct {
	Owner    string    `json:"owner,omitempty"`
	Name     string    `json:"name"`
	Role     auth.Role `json:"role"`
	TTLHours int       `json:"ttl_hours"`
}

// TokenCreatedResponse returns the token once, with its description.
type TokenCreatedResponse struct {
	Token string         `json:"token"`
	Info  auth.TokenInfo `json:"info"`
}

// TokensResponse lists API tokens (never their values).
type TokensResponse struct {
	Tokens []auth.TokenInfo `json:"tokens"`
}

// AuditResponse lists audit records, newest first.
type AuditResponse struct {
	Records []audit.Record `json:"records"`
}

// AuditVerifyResponse is the result of walking the audit log.
type AuditVerifyResponse struct {
	OK      bool   `json:"ok"`
	Records int    `json:"records"`
	LastSeq uint64 `json:"last_seq"`
	Error   string `json:"error,omitempty"`
}

// StatusResponse is the status page.
type StatusResponse struct {
	Version string    `json:"version"`
	Time    time.Time `json:"time"`
	// AuditRotationFailing is true while the audit log cannot start a new segment: the active file then grows past its limit until
	// the cause (full disk, a file in the way) is cured.
	AuditRotationFailing bool `json:"audit_rotation_failing,omitempty"`
	// AuditForward is present when audit records are forwarded to a collector.
	AuditForward *ForwardResponse `json:"audit_forward,omitempty"`
	// License is present when the service knows where the host's license stands.
	License *LicenseResponse `json:"license,omitempty"`
	// Alarms counts the active alarms by severity; present when the service keeps alarms.
	Alarms *AlarmSummary `json:"alarms,omitempty"`
	// ConfigWarnings are the warnings of the running configuration that ask for a change; absent when there is none.
	ConfigWarnings []config.Warning `json:"config_warnings,omitempty"`
	// Source is where the corresponding source of this build is offered (AGPL-3.0-only, section 13).
	Source SourceResponse `json:"source"`
}

// AboutResponse is what anybody who can reach the service is told: the version and the offer of the source.
type AboutResponse struct {
	Version string         `json:"version"`
	Source  SourceResponse `json:"source"`
}

// SourceResponse is the offer of the source: the license of the program and where its source is.
type SourceResponse struct {
	License string `json:"license"`
	URL     string `json:"url"`
}

// LicenseResponse is the license state. Notice is set while the license has expired: the system is then not operating under a valid
// license and the operator must be told in every place that looks (docs/LICENSING.md).
type LicenseResponse struct {
	State       string     `json:"state"`
	Edition     string     `json:"edition"`
	MaxSessions int        `json:"max_sessions"` // 0 when Unlimited
	Unlimited   bool       `json:"unlimited,omitempty"`
	Expires     *time.Time `json:"expires,omitempty"`
	GraceEnds   *time.Time `json:"grace_ends,omitempty"`
	// UpdatesUntil is the end of the updates and support a perpetual license includes.
	UpdatesUntil *time.Time `json:"updates_until,omitempty"`
	Notice       string     `json:"notice,omitempty"`
	// Clock is what the clock-rollback guard says; absent while the clock is fine and was never acknowledged.
	Clock *ClockResponse `json:"clock,omitempty"`
	// TimeSources says what is wrong with the time configuration of a subscription host (state unexpected, missing or not_checked; offending names the
	// directives); absent when it is fine.
	TimeSources *TimeSourcesResponse `json:"time_sources,omitempty"`
}

// TimeSourcesResponse is the check of the time sources.
type TimeSourcesResponse struct {
	State     string   `json:"state"`
	Offending []string `json:"offending,omitempty"`
}

// ClockResponse is the guard's verdict: mode is ok, rollback (the licensed features keep working until grace_ends) or locked (the free tier applies).
type ClockResponse struct {
	Mode          string     `json:"mode"`
	Since         *time.Time `json:"since,omitempty"`
	GraceEnds     *time.Time `json:"grace_ends,omitempty"`
	BehindSeconds int64      `json:"behind_seconds,omitempty"`
	// GraceUsedSeconds is how much of the grace earlier rollbacks used (it stays used until the clock is synchronised or an administrator acknowledges).
	GraceUsedSeconds int64      `json:"grace_used_seconds,omitempty"`
	Tampered         bool       `json:"tampered,omitempty"`
	AckedAt          *time.Time `json:"acked_at,omitempty"`
	AckedBy          string     `json:"acked_by,omitempty"`
	// NoLock says the clock decides no licensed feature on this host (a perpetual license, or nothing licensed to take): the clock is wrong, but nothing is
	// switched off.
	NoLock bool `json:"no_lock,omitempty"`
}

// ClockAckResponse says the acknowledgement was asked for; the helper that keeps the guard carries it out within a minute or so, and the status shows it.
type ClockAckResponse struct {
	Requested bool `json:"requested"`
}

// ForwardResponse is the forwarding's state: the newest record sent, the newest record there is, and whether it is failing.
type ForwardResponse struct {
	Acked     uint64 `json:"acked"`
	Head      uint64 `json:"head"`
	Connected bool   `json:"connected"`
	Failing   bool   `json:"failing"`
}

// newValue returns a pointer to a new zero value of the type of v.
var cleanTarget = regexp.MustCompile(`^[A-Za-z0-9._@:-]{1,64}$`)

// safeTarget is what the audit record names as the target: the text as it came when it is plain, a stand-in otherwise (it comes from
// the request, and an audit field refuses what is long or not printable).
func (s *Server) safeTarget(v string) string {
	if cleanTarget.MatchString(v) {
		return v
	}
	return s.deps.Audit.Unknown(v)
}

func newValue(v any) any { return reflect.New(reflect.TypeOf(v)).Interface() }

func (s *Server) baseRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Path: "/v1/openapi.json", OperationID: "openapi", Summary: "The OpenAPI 3.1 document of this API", Auth: AuthNone,
			Handler: func(*Call) (any, error) { return rawJSON(s.doc), nil }},
		{Method: http.MethodGet, Path: "/v1/source", OperationID: "source", Summary: "The version and where the source of this build is offered (AGPL-3.0-only, section 13); no login",
			Auth: AuthNone, Response: AboutResponse{}, Handler: func(*Call) (any, error) {
				return AboutResponse{Version: s.deps.Version, Source: SourceResponse{License: buildinfo.SPDX, URL: s.sourceURL()}}, nil
			}},
		{Method: http.MethodPost, Path: "/v1/login", OperationID: "login", Summary: "Log in with a user name and password and get a session token",
			Auth: AuthNone, Request: LoginRequest{}, Response: LoginResponse{}, Audited: true, Handler: s.login},
		{Method: http.MethodPost, Path: "/v1/logout", OperationID: "logout", Summary: "End the session of the token", Auth: AuthToken, Audited: true, Handler: s.logout},
		{Method: http.MethodGet, Path: "/v1/me", OperationID: "me", Summary: "Who the token is and what it may do", Auth: AuthToken, Response: MeResponse{}, Handler: s.me},
		{Method: http.MethodPost, Path: "/v1/password", OperationID: "password.change", Summary: "Change the password of the caller (ends their sessions and API tokens and returns a new session)",
			Auth: AuthToken, Request: PasswordRequest{}, Response: PasswordResponse{}, Audited: true, Handler: s.changePassword},
		{Method: http.MethodGet, Path: "/v1/status", OperationID: "status", Summary: "The version and the time", Auth: AuthPermission, Permission: auth.PermStatusRead,
			Response: StatusResponse{}, Handler: s.status},
		{Method: http.MethodGet, Path: "/v1/users", OperationID: "users.list", Summary: "List the users", Auth: AuthPermission, Permission: auth.PermUsersManage,
			Response: UsersResponse{}, Audited: true, Handler: s.usersList},
		{Method: http.MethodPost, Path: "/v1/users", OperationID: "users.create", Summary: "Create a user, who must change the password at the first login",
			Auth: AuthPermission, Permission: auth.PermUsersManage, Request: UserCreateRequest{}, Response: UserCreatedResponse{}, Status: http.StatusCreated, Audited: true, Handler: s.userCreate},
		{Method: http.MethodPatch, Path: "/v1/users/{name}", OperationID: "users.update", Summary: "Change the role of a user",
			Auth: AuthPermission, Permission: auth.PermUsersManage, Request: UserPatchRequest{}, Audited: true, Handler: s.userPatch},
		{Method: http.MethodPost, Path: "/v1/users/{name}/reset", OperationID: "users.reset", Summary: "Set a new password for a user, who must change it at the next login",
			Auth: AuthPermission, Permission: auth.PermUsersManage, Request: UserResetRequest{}, Audited: true, Handler: s.userReset},
		{Method: http.MethodDelete, Path: "/v1/users/{name}", OperationID: "users.delete", Summary: "Delete a user",
			Auth: AuthPermission, Permission: auth.PermUsersManage, Audited: true, Handler: s.userDelete},
		{Method: http.MethodPost, Path: "/v1/license/clock/ack", OperationID: "license.clock.ack", Summary: "Say that the system clock is right after a rollback was found (or a lock, a damaged record of the time, or a grace that was used): clears them",
			Auth: AuthPermission, Permission: auth.PermLicenseManage, Response: ClockAckResponse{}, Status: http.StatusAccepted, Audited: true, Handler: s.clockAck},
		{Method: http.MethodGet, Path: "/v1/tokens", OperationID: "tokens.list", Summary: "List the API tokens (never their values)",
			Auth: AuthPermission, Permission: auth.PermUsersManage, Response: TokensResponse{}, Audited: true, Handler: s.tokensList},
		{Method: http.MethodPost, Path: "/v1/tokens", OperationID: "tokens.create", Summary: "Issue an API token (shown once)",
			Auth: AuthPermission, Permission: auth.PermUsersManage, Request: TokenCreateRequest{}, Response: TokenCreatedResponse{}, Status: http.StatusCreated,
			Audited: true, Handler: s.tokenCreate},
		{Method: http.MethodDelete, Path: "/v1/tokens/{id}", OperationID: "tokens.revoke", Summary: "Revoke an API token",
			Auth: AuthPermission, Permission: auth.PermUsersManage, Audited: true, Handler: s.tokenRevoke},
		{Method: http.MethodGet, Path: "/v1/audit", OperationID: "audit.list", Summary: "The newest audit records (query: limit, 1 to 1000, default 100)",
			Auth: AuthPermission, Permission: auth.PermAuditRead, Response: AuditResponse{}, Audited: true, Handler: s.auditList},
		{Method: http.MethodGet, Path: "/v1/audit/verify", OperationID: "audit.verify", Summary: "Walk the audit log's chain and checkpoint",
			Auth: AuthPermission, Permission: auth.PermAuditRead, Response: AuditVerifyResponse{}, Audited: true, Handler: s.auditVerify},
	}
}

// rawJSON is a response that is already encoded.
type rawJSON []byte

// MarshalJSON returns the bytes as they are.
func (r rawJSON) MarshalJSON() ([]byte, error) { return r, nil }

// ---- authentication ------------------------------------------------------------------------------

func (s *Server) knownUser(name string) bool {
	us, err := s.deps.Auth.Users(auth.System)
	if err != nil {
		return false
	}
	for _, u := range us {
		if u.Name == name {
			return true
		}
	}
	return false
}

func (s *Server) login(c *Call) (any, error) {
	req := c.Body.(*LoginRequest)
	// A name that is not a user is never recorded as typed: it may be a password in the wrong box.
	if len(req.Username) > 64 || !s.knownUser(req.Username) {
		c.Actor(s.deps.Audit.Unknown(req.Username))
	} else {
		c.Actor(req.Username)
	}
	c.Target("session")
	p, tok, err := s.deps.Auth.LoginSession(req.Username, req.Password, c.Source)
	if err != nil {
		return nil, err
	}
	c.Actor(p.Name)
	c.role = string(p.Role)
	return LoginResponse{Token: tok, Expires: s.deps.Now().UTC().Add(auth.SessionTTL), Role: p.Role, MustChangePassword: p.MustChange}, nil
}

func (s *Server) logout(c *Call) (any, error) {
	c.Target("session")
	if c.P.Kind == "session" {
		_ = s.deps.Auth.Logout(c.Token)
	} else {
		c.skipAudit = true // an API token is not a session: nothing happened
	}
	return nil, nil
}

func (s *Server) me(c *Call) (any, error) {
	return MeResponse{Name: c.P.Name, Role: c.P.Role, Kind: c.P.Kind, MustChangePassword: c.P.MustChange, Permissions: c.P.Role.Permissions(), Realm: c.P.Realm}, nil
}

func (s *Server) changePassword(c *Call) (any, error) {
	if c.P.Kind != "session" {
		return nil, errf(http.StatusForbidden, "forbidden", "an API token cannot change a password")
	}
	if c.P.Realm != "" {
		return nil, errf(http.StatusForbidden, "external_user", "this account is managed by the sign-in provider: the password is changed there")
	}
	req := c.Body.(*PasswordRequest)
	c.Target(c.P.Name)
	if _, err := s.deps.Auth.ChangePassword(c.P.Name, req.OldPassword, req.NewPassword, c.Source); err != nil {
		return nil, err
	}
	tok, err := s.deps.Auth.IssueSession(c.P.Name)
	if err != nil {
		return nil, err
	}
	return PasswordResponse{Token: tok, Expires: s.deps.Now().UTC().Add(auth.SessionTTL)}, nil
}

func (s *Server) status(*Call) (any, error) {
	out := StatusResponse{Version: s.deps.Version, Time: s.deps.Now().UTC(), AuditRotationFailing: s.deps.Audit.RotateError() != nil,
		Source: SourceResponse{License: buildinfo.SPDX, URL: s.sourceURL()}}
	if s.deps.AuditForward != nil {
		f := s.deps.AuditForward()
		out.AuditForward = &ForwardResponse{Acked: f.Acked, Head: f.Head, Connected: f.Connected, Failing: f.Error != ""}
	}
	if s.deps.License != nil {
		out.License = licenseResponse(s.deps.License())
	}
	if s.deps.Alarms != nil {
		out.Alarms = summarize(s.deps.Alarms.Active())
	}
	out.ConfigWarnings = s.configWarnings()
	return out, nil
}

func licenseResponse(l LicenseStatus) *LicenseResponse {
	r := &LicenseResponse{State: l.State, Edition: l.Edition, MaxSessions: l.MaxSessions, Unlimited: l.Unlimited}
	if !l.UpdatesUntil.IsZero() {
		u := l.UpdatesUntil.UTC()
		r.UpdatesUntil = &u
	}
	if !l.Expires.IsZero() {
		e := l.Expires.UTC()
		r.Expires = &e
	}
	if !l.GraceEnds.IsZero() {
		g := l.GraceEnds.UTC()
		r.GraceEnds = &g
	}
	if l.State == "grace" || l.State == "expired" {
		r.Notice = "the license has expired: the system is not operating under a valid license"
	}
	if n := license.V2Notice(license.State(l.State), l.UpdatesUntil, l.GraceEnds); n != "" {
		r.Notice = n
	}
	if t := l.TimeSources; t != nil {
		r.TimeSources = &TimeSourcesResponse{State: t.State, Offending: append([]string(nil), t.Offending...)}
		if n := license.TimeSourcesNotice(&license.PublishedTimeSources{State: t.State, Offending: t.Offending}); n != "" {
			if r.Notice != "" {
				r.Notice += " "
			}
			r.Notice += n
		}
	}
	if c := l.Clock; c != nil {
		r.Clock = clockResponse(c)
		if n := license.ClockNotice(clockPublished(c)); n != "" {
			if r.Notice != "" {
				r.Notice += " "
			}
			r.Notice += n
		}
	}
	return r
}

func clockResponse(c *ClockStatus) *ClockResponse {
	r := &ClockResponse{Mode: c.Mode, BehindSeconds: c.BehindSeconds, GraceUsedSeconds: c.GraceUsedSeconds, Tampered: c.Tampered, NoLock: c.NoLock, AckedBy: c.AckedBy}
	for _, f := range []struct {
		from time.Time
		to   **time.Time
	}{{c.Since, &r.Since}, {c.GraceEnds, &r.GraceEnds}, {c.AckedAt, &r.AckedAt}} {
		if !f.from.IsZero() {
			t := f.from.UTC()
			*f.to = &t
		}
	}
	return r
}

func clockPublished(c *ClockStatus) *license.PublishedClock {
	return &license.PublishedClock{Mode: license.ClockMode(c.Mode), Since: c.Since, GraceEnds: c.GraceEnds, BehindSeconds: c.BehindSeconds, GraceUsedSeconds: c.GraceUsedSeconds, Tampered: c.Tampered, NoLock: c.NoLock}
}

// clockAckEvery is how often an acknowledgement may be asked for: the helper takes a minute or so to carry one out.
const clockAckEvery = 30 * time.Second

// clockAck asks for the clock-rollback guard to be told that the clock is right. The helper that keeps the guard does it (this service cannot write
// its state); the request is refused when the status shows nothing to acknowledge, so that it cannot be used to move the mark at will.
func (s *Server) clockAck(c *Call) (any, error) {
	if s.deps.License == nil || s.deps.AckClock == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this host does not keep a license clock guard")
	}
	l := s.deps.License()
	if l.State == "unknown" {
		return nil, errf(http.StatusServiceUnavailable, "license_state_unknown", "the license state is not known yet: try again in a few minutes")
	}
	if l.Clock == nil || (l.Clock.Mode == string(license.ClockOK) && l.Clock.GraceUsedSeconds == 0) {
		return nil, errf(http.StatusConflict, "nothing_to_acknowledge", "the clock is fine and no grace is used: there is nothing to acknowledge")
	}
	c.Target("license.clock")
	c.Note("mode", l.Clock.Mode)
	c.Note("behind_seconds", strconv.FormatInt(l.Clock.BehindSeconds, 10))
	if s.tooSoon("license.clock.ack", clockAckEvery) {
		e := errf(http.StatusTooManyRequests, "too_soon", "an acknowledgement was asked for a moment ago, wait %s", clockAckEvery)
		e.RetryAfter = int(clockAckEvery / time.Second)
		return nil, e
	}
	if err := s.deps.AckClock(c.P.Name); err != nil {
		return nil, errf(http.StatusInternalServerError, "failed", "the acknowledgement could not be asked for")
	}
	return ClockAckResponse{Requested: true}, nil
}

// ---- users and tokens ----------------------------------------------------------------------------

func (s *Server) usersList(c *Call) (any, error) {
	us, err := s.deps.Auth.Users(c.P)
	if err != nil {
		return nil, err
	}
	ext, err := s.deps.Auth.ExternalUsers(c.P)
	if err != nil {
		return nil, err
	}
	keys, err := s.deps.Auth.SSHKeyCounts(c.P)
	if err != nil {
		return nil, err
	}
	return UsersResponse{Users: us, External: ext, SSHKeys: keys}, nil
}

func (s *Server) userCreate(c *Call) (any, error) {
	req := c.Body.(*UserCreateRequest)
	c.Target(s.safeTarget(req.Name))
	c.Note("role", audit.SafeText(string(req.Role), 32))
	if err := s.deps.Auth.CreateUser(c.P, req.Name, req.Role, req.Password); err != nil {
		return nil, err
	}
	return UserCreatedResponse{Name: req.Name, Role: req.Role, MustChangePassword: true}, nil
}

// UserCreatedResponse says what was made.
type UserCreatedResponse struct {
	Name               string    `json:"name"`
	Role               auth.Role `json:"role"`
	MustChangePassword bool      `json:"must_change_password"`
}

// externalName refuses a user of single sign-on where a local user is meant: their role and their account are the provider's.
func externalName(name string) error {
	if strings.Contains(name, ":") {
		return errf(http.StatusConflict, "external_user", "that user signs in through a provider: its role comes from the provider's groups, and it has no password here")
	}
	return nil
}

func (s *Server) userPatch(c *Call) (any, error) {
	req := c.Body.(*UserPatchRequest)
	name := c.R.PathValue("name")
	c.Target(s.safeTarget(name))
	if err := externalName(name); err != nil {
		return nil, err
	}
	c.Note("role", audit.SafeText(string(req.Role), 32))
	return nil, s.deps.Auth.SetRole(c.P, name, req.Role)
}

func (s *Server) userReset(c *Call) (any, error) {
	req := c.Body.(*UserResetRequest)
	name := c.R.PathValue("name")
	c.Target(s.safeTarget(name))
	if err := externalName(name); err != nil {
		return nil, err
	}
	return nil, s.deps.Auth.ResetPassword(c.P, name, req.Password)
}

func (s *Server) userDelete(c *Call) (any, error) {
	name := c.R.PathValue("name")
	c.Target(s.safeTarget(name))
	if err := externalName(name); err != nil {
		return nil, err
	}
	return nil, s.deps.Auth.DeleteUser(c.P, name)
}

func (s *Server) tokensList(c *Call) (any, error) {
	owner := c.R.URL.Query().Get("owner")
	ts, err := s.deps.Auth.Tokens(c.P, owner)
	if err != nil {
		return nil, err
	}
	return TokensResponse{Tokens: ts}, nil
}

func (s *Server) tokenCreate(c *Call) (any, error) {
	req := c.Body.(*TokenCreateRequest)
	owner := req.Owner
	if owner == "" {
		owner = c.P.Name
	}
	if req.TTLHours < 1 || req.TTLHours > int(auth.MaxAPITokenTTL/time.Hour) {
		return nil, errf(http.StatusBadRequest, "invalid", "ttl_hours is 1 to %d", int(auth.MaxAPITokenTTL/time.Hour))
	}
	c.Target(s.safeTarget(owner))
	c.Note("tlabel", audit.SafeText(req.Name, 64))
	c.Note("role", audit.SafeText(string(req.Role), 32))
	tok, info, err := s.deps.Auth.IssueAPIToken(c.P, owner, req.Name, req.Role, time.Duration(req.TTLHours)*time.Hour)
	if err != nil {
		return nil, err
	}
	c.Note("issued_tid", info.ID)
	return TokenCreatedResponse{Token: tok, Info: info}, nil
}

func (s *Server) tokenRevoke(c *Call) (any, error) {
	id := c.R.PathValue("id")
	c.Target(s.safeTarget(id))
	return nil, s.deps.Auth.RevokeToken(c.P, id)
}

// ---- audit ---------------------------------------------------------------------------------------

func (s *Server) auditList(c *Call) (any, error) {
	limit := 100
	if v := c.R.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > audit.MaxRead {
			return nil, errf(http.StatusBadRequest, "invalid", "limit is 1 to %d", audit.MaxRead)
		}
		limit = n
	}
	if s.tooSoon("audit.list", listEvery) {
		e := errf(http.StatusTooManyRequests, "too_soon", "the audit log was read a moment ago, wait %s", listEvery)
		e.RetryAfter = int(listEvery / time.Second)
		return nil, e
	}
	rs, err := audit.Read(s.deps.AuditDir, s.deps.AuditKey, limit)
	if err != nil {
		s.deps.Logf("api: reading the audit log: %v", err)
		return nil, errf(http.StatusInternalServerError, "audit_unreadable", "the audit log does not verify: audit verify in the console of the SBC says where")
	}
	return AuditResponse{Records: rs}, nil
}

// scrub removes the server's own directory from a message that leaves it.
func (s *Server) scrub(msg string) string {
	if d := s.deps.AuditDir; d != "" {
		msg = strings.ReplaceAll(msg, d, "<audit directory>")
	}
	return msg
}

func (s *Server) auditVerify(c *Call) (any, error) {
	if s.tooSoon("audit.verify", verifyEvery) {
		e := errf(http.StatusTooManyRequests, "too_soon", "the audit log was verified a moment ago, wait %s", verifyEvery)
		e.RetryAfter = int(verifyEvery / time.Second)
		return nil, e
	}
	res, err := audit.Verify(s.deps.AuditDir, s.deps.AuditKey)
	if err != nil {
		c.Note("verify", "failed")
		return AuditVerifyResponse{OK: false, Records: res.Records, LastSeq: res.LastSeq, Error: s.scrub(strings.TrimPrefix(err.Error(), "audit: "))}, nil
	}
	return AuditVerifyResponse{OK: true, Records: res.Records, LastSeq: res.LastSeq}, nil
}
