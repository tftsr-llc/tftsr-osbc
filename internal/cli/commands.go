// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// ---- session -------------------------------------------------------------------------------------

func (s *Shell) cmdLogin(ctx context.Context, args []string, _ string) error {
	if len(args) > 1 {
		return errors.New("usage: login [USER]")
	}
	name := ""
	if len(args) == 1 {
		name = args[0]
	}
	if name == "" {
		return errors.New("usage: login USER")
	}
	pw, err := s.lastPassword("Password: ")
	if err != nil {
		return err
	}
	var res api.LoginResponse
	c := *s.Client
	c.Token = ""
	if err := c.Do(ctx, "POST", "/v1/login", api.LoginRequest{Username: name, Password: pw}, &res, nil); err != nil {
		return err
	}
	return s.keep(res.Token, res.Expires, string(res.Role), res.MustChangePassword)
}

// keep makes the token the client's and saves it in the session file. role is empty when it is not news (after a password change).
func (s *Shell) keep(token string, expires time.Time, role string, must bool) error {
	s.Client.Token = token
	s.apiOps, s.apiWithheld = nil, nil // what the tree offers was read for another session
	if s.SessionPath != "" {
		if err := SaveSession(s.SessionPath, Session{Server: s.Server, Token: token, Expires: expires}); err != nil {
			return fmt.Errorf("logged in, but the session could not be kept: %w", err)
		}
	}
	if role != "" {
		s.outf("logged in (role %s)\n", safe(role))
	} else {
		s.outln("password changed")
	}
	if must {
		s.outln("You must change your password before you can do anything else: run `password`.")
	}
	return nil
}

// roleOf is a role as typed: the server decides whether it is one.
func roleOf(s string) auth.Role { return auth.Role(strings.ToLower(s)) }

func (s *Shell) cmdLogout(ctx context.Context, args []string, _ string) error {
	if len(args) != 0 {
		return errors.New("usage: logout")
	}
	var err error
	if s.Client.Token != "" {
		err = s.Client.Do(ctx, "POST", "/v1/logout", nil, nil, nil)
	}
	s.Client.Token = ""
	s.apiOps, s.apiWithheld = nil, nil
	if s.SessionPath != "" {
		if cerr := ClearSession(s.SessionPath); cerr != nil && err == nil {
			err = cerr
		}
	}
	if err == nil {
		s.outln("logged out")
	}
	return err
}

func (s *Shell) cmdPassword(ctx context.Context, args []string, _ string) error {
	if len(args) != 0 {
		return errors.New("usage: password")
	}
	s.distrust()
	oldPW, err := s.Password("Current password: ")
	if err != nil {
		return err
	}
	newPW, err := s.readPasswordTwice("New password: ")
	if err != nil {
		return err
	}
	var res api.PasswordResponse
	if err := s.Client.Do(ctx, "POST", "/v1/password", api.PasswordRequest{OldPassword: oldPW, NewPassword: newPW}, &res, nil); err != nil {
		return err
	}
	// the change ended every session of the user, and this answer carries the one that replaces them
	return s.keep(res.Token, res.Expires, "", false)
}

// ---- show ----------------------------------------------------------------------------------------

func (s *Shell) showWhoami(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "show whoami"); err != nil {
		return err
	}
	var me api.MeResponse
	raw, err := s.get(ctx, "/v1/me", &me)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	perms := make([]string, len(me.Permissions))
	for i, p := range me.Permissions {
		perms[i] = string(p)
	}
	s.outf("name: %s\nkind: %s\nrole: %s\npermissions: %s\n", safe(me.Name), safe(me.Kind), safe(me.Role), safe(strings.Join(perms, ", ")))
	if me.MustChangePassword {
		s.outln("NOTICE: you must change your password (run `password`)")
	}
	return nil
}

// showVersion tells what is running and where the source of it is offered (AGPL-3.0-only, section 13). What this client offers is printed
// first; the server's part comes from a route that needs no login, so every user gets it, and fails the command when it cannot be had. A
// source URL from the server is shown only when it is a valid offer: it is text from a machine that may not be ours.
func (s *Shell) showVersion(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "show version"); err != nil {
		return err
	}
	var about api.AboutResponse
	_, err := s.get(ctx, "/v1/source", &about)
	if s.JSON {
		out := map[string]any{"client": map[string]string{"version": buildinfo.Version, "license": buildinfo.SPDX, "url": buildinfo.SourceURL}}
		if err == nil {
			// built from what was decoded, not passed through: the URL is there only when it is a valid offer
			var url any
			if buildinfo.CheckSource(about.Source.URL) == nil {
				url = about.Source.URL
			}
			out["server"] = map[string]any{"version": about.Version, "source": map[string]any{"license": about.Source.License, "url": url}}
		}
		s.printJSON(out)
		return err
	}
	s.outf("osbc-cli %s: %s; source code: %s\n", safe(buildinfo.Version), buildinfo.SPDX, safe(buildinfo.SourceURL))
	if err != nil {
		return err
	}
	s.outf("server version: %s; %s; source code: %s\n", safe(about.Version), safe(about.Source.License), offered(about.Source.URL))
	return nil
}

// offered is the source URL a server gave, as it may be printed.
func offered(u string) string {
	switch {
	case u == "":
		return "(not reported)"
	case buildinfo.CheckSource(u) != nil:
		return "(the server sent no valid source URL)"
	}
	return u
}

func (s *Shell) showStatus(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "show status"); err != nil {
		return err
	}
	var st api.StatusResponse
	raw, err := s.get(ctx, "/v1/status", &st)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	s.outf("version: %s\ntime: %s\n", safe(st.Version), ts(st.Time))
	if a := st.Alarms; a != nil {
		s.outf("alarms: %d critical, %d major, %d minor, %d warning, %d info; %d not acknowledged (show alarms)\n", a.Critical, a.Major, a.Minor, a.Warning, a.Info, a.Unacknowledged)
	}
	if l := st.License; l != nil {
		if l.Unlimited {
			s.outf("license: %s, %s, unlimited sessions", safe(l.State), safe(l.Edition))
		} else {
			s.outf("license: %s, %s, %d sessions", safe(l.State), safe(l.Edition), l.MaxSessions)
		}
		if l.UpdatesUntil != nil {
			s.outf(", updates until %s", ts(*l.UpdatesUntil))
		}
		if l.Expires != nil {
			s.outf(", expires %s", ts(*l.Expires))
		}
		if l.GraceEnds != nil {
			s.outf(", grace ends %s", ts(*l.GraceEnds))
		}
		s.outln()
		if c := l.Clock; c != nil {
			s.outf("clock: %s", safe(c.Mode))
			if c.BehindSeconds > 0 {
				s.outf(", %s behind the highest time seen", license.DaysPhrase(time.Duration(c.BehindSeconds)*time.Second))
			}
			if c.GraceUsedSeconds > 0 {
				if d := c.GraceUsedSeconds / 86400; d > 0 {
					s.outf(", %d days of the grace used", d)
				} else {
					s.outf(", less than a day of the grace used")
				}
			}
			if c.Tampered {
				s.outf(", the record of the time was damaged")
			}
			if c.NoLock {
				s.outf(", the clock decides no licensed feature here")
			}
			if c.GraceEnds != nil {
				s.outf(", grace ends %s", ts(*c.GraceEnds))
			}
			if c.AckedAt != nil {
				s.outf(", acknowledged %s by %s", ts(*c.AckedAt), safe(c.AckedBy))
			}
			s.outln()
		}
		if t := l.TimeSources; t != nil {
			names := make([]string, len(t.Offending))
			for i, o := range t.Offending {
				names[i] = safe(o)
			}
			if len(names) > 0 {
				s.outf("time sources: %s (%s)\n", safe(t.State), strings.Join(names, ", "))
			} else {
				s.outf("time sources: %s\n", safe(t.State))
			}
		}
		if l.Notice != "" {
			s.outln("NOTICE:", safe(l.Notice))
		}
	}
	if f := st.AuditForward; f != nil {
		s.outf("audit forwarding: sent up to %d of %d, connected %t, failing %t\n", f.Acked, f.Head, f.Connected, f.Failing)
	}
	if st.AuditRotationFailing {
		s.outln("NOTICE: the audit log cannot rotate: free disk space")
	}
	s.outWarnings("", st.ConfigWarnings)
	return nil
}

// part prints the whole document or the value at a path.
func (s *Shell) part(doc map[string]any, args []string) error {
	if len(args) > 1 {
		return errors.New("usage: ... [PATH]")
	}
	if len(args) == 0 {
		s.printJSON(doc)
		return nil
	}
	v, err := Get(doc, args[0])
	if err != nil {
		return err
	}
	s.printJSON(v)
	return nil
}

func (s *Shell) showRunning(ctx context.Context, args []string, _ string) error {
	var res struct {
		Version int            `json:"version"`
		Digest  string         `json:"digest"`
		Config  map[string]any `json:"config"`

		Warnings []config.Warning `json:"warnings"`
	}
	raw, err := s.get(ctx, "/v1/config", nil)
	if err != nil {
		return err
	}
	doc, err := decodeEnvelope(raw, &res)
	if err != nil {
		return err
	}
	if s.JSON && len(args) == 0 {
		s.printRaw(raw)
		return nil
	}
	s.outf("# version %d, digest %s\n", res.Version, safe(short(res.Digest)))
	if len(args) == 0 {
		s.outWarnings("# ", res.Warnings)
	}
	return s.part(doc, args)
}

// decodeEnvelope decodes an answer that holds a configuration under "config", keeping numbers exactly, and returns that document.
func decodeEnvelope(raw []byte, into any) (map[string]any, error) {
	top, err := DecodeDoc(raw)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, into)
	doc, ok := top["config"].(map[string]any)
	if !ok {
		return map[string]any{}, nil
	}
	return doc, nil
}

func short(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

func (s *Shell) showCandidate(ctx context.Context, args []string, _ string) error {
	var res struct {
		Revision int              `json:"revision"`
		Present  bool             `json:"present"`
		Warnings []config.Warning `json:"warnings"`
	}
	raw, err := s.get(ctx, "/v1/config/candidate", nil)
	if err != nil {
		return err
	}
	doc, err := decodeEnvelope(raw, &res)
	if err != nil {
		return err
	}
	if s.JSON && len(args) == 0 {
		s.printRaw(raw)
		return nil
	}
	if !res.Present {
		s.outf("no candidate (revision %d)\n", res.Revision)
		return nil
	}
	s.outf("# candidate, revision %d\n", res.Revision)
	if len(args) == 0 {
		s.outWarnings("# ", res.Warnings)
	}
	return s.part(doc, args)
}

func (s *Shell) showDiff(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "show config diff"); err != nil {
		return err
	}
	var d struct {
		Changed  bool             `json:"changed"`
		Diff     string           `json:"diff"`
		Warnings []config.Warning `json:"warnings"`
	}
	raw, err := s.get(ctx, "/v1/config/diff", &d)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	if !d.Changed {
		s.outln("no changes: the candidate is the running configuration")
	} else {
		s.outln(safeLines(d.Diff))
	}
	s.outWarnings("", d.Warnings)
	return nil
}

// safeLines is safe() for text of several lines.
func safeLines(t string) string {
	lines := strings.Split(strings.TrimRight(t, "\n"), "\n")
	for i, l := range lines {
		lines[i] = safe(l)
	}
	return strings.Join(lines, "\n")
}

func (s *Shell) showVersions(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "versions"); err != nil {
		return err
	}
	var v api.VersionsResponse
	raw, err := s.get(ctx, "/v1/config/versions", &v)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	w := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "VERSION\tTIME\tBY\tDIGEST\tNOTE")
	for _, x := range v.Versions {
		_, _ = fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\n", x.N, ts(x.Time), safe(x.Actor), safe(short(x.Digest)), safe(x.Note))
	}
	_ = w.Flush()
	if v.Pending != nil {
		s.outf("NOTICE: version %d waits for its confirmation until %s: run `confirm` (configure mode) or it reverts\n", v.Pending.Version, ts(v.Pending.Deadline))
	}
	if v.RevertError != "" {
		s.outln("NOTICE:", safe(v.RevertError))
	}
	return nil
}

func (s *Shell) showUsers(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "show users"); err != nil {
		return err
	}
	var u api.UsersResponse
	raw, err := s.get(ctx, "/v1/users", &u)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	w := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tROLE\tMUST CHANGE PASSWORD\tCREATED")
	for _, x := range u.Users {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%t\t%s\n", safe(x.Name), safe(x.Role), x.MustChange, ts(x.Created))
	}
	return w.Flush()
}

func (s *Shell) showTokens(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "show tokens"); err != nil {
		return err
	}
	var t api.TokensResponse
	raw, err := s.get(ctx, "/v1/tokens", &t)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	w := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tNAME\tOWNER\tROLE\tEXPIRES")
	for _, x := range t.Tokens {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", safe(x.ID), safe(x.Name), safe(x.Owner), safe(x.Role), ts(x.Expires))
	}
	return w.Flush()
}

func (s *Shell) showAudit(ctx context.Context, args []string, _ string) error {
	n := 20
	if len(args) > 1 {
		return errors.New("usage: show audit [COUNT]")
	}
	if len(args) == 1 {
		var err error
		if n, err = parseInt(args[0], 1, 1000, "COUNT"); err != nil {
			return err
		}
	}
	var a api.AuditResponse
	raw, err := s.get(ctx, fmt.Sprintf("/v1/audit?limit=%d", n), &a)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	w := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "SEQ\tTIME\tACTOR\tACTION\tTARGET\tRESULT")
	for _, r := range a.Records {
		_, _ = fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", r.Seq, ts(r.Time), safe(r.Actor), safe(r.Action), safe(r.Target), safe(r.Result))
	}
	return w.Flush()
}

func (s *Shell) showAuditVerify(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "show audit verify"); err != nil {
		return err
	}
	var v api.AuditVerifyResponse
	raw, err := s.get(ctx, "/v1/audit/verify", &v)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
	} else if v.OK {
		s.outf("the audit log verifies: %d records, last %d\n", v.Records, v.LastSeq)
	} else {
		s.outf("THE AUDIT LOG DOES NOT VERIFY: %s\n", safe(v.Error))
	}
	if !v.OK {
		return errors.New("the audit log does not verify")
	}
	return nil
}

// ---- users and tokens ----------------------------------------------------------------------------

func (s *Shell) userCreate(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 2, "user create NAME ROLE"); err != nil {
		return err
	}
	pw, err := s.readPasswordTwice("First password for " + args[0] + ": ")
	if err != nil {
		return err
	}
	if err := s.Client.Do(ctx, "POST", "/v1/users", api.UserCreateRequest{Name: args[0], Role: roleOf(args[1]), Password: pw}, nil, nil); err != nil {
		return err
	}
	s.outf("user %s made; they must change the password at the first login\n", safe(args[0]))
	return nil
}

func (s *Shell) userRole(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 2, "user role NAME ROLE"); err != nil {
		return err
	}
	if err := checkName(args[0]); err != nil {
		return err
	}
	return s.Client.Do(ctx, "PATCH", "/v1/users/"+seg(args[0]), api.UserPatchRequest{Role: roleOf(args[1])}, nil, nil)
}

func (s *Shell) userReset(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 1, "user reset NAME"); err != nil {
		return err
	}
	if err := checkName(args[0]); err != nil {
		return err
	}
	pw, err := s.readPasswordTwice("New first password for " + args[0] + ": ")
	if err != nil {
		return err
	}
	return s.Client.Do(ctx, "POST", "/v1/users/"+seg(args[0])+"/reset", api.UserResetRequest{Password: pw}, nil, nil)
}

func (s *Shell) userDelete(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 1, "user delete NAME"); err != nil {
		return err
	}
	if err := checkName(args[0]); err != nil {
		return err
	}
	return s.Client.Do(ctx, "DELETE", "/v1/users/"+seg(args[0]), nil, nil, nil)
}

func (s *Shell) tokenCreate(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 3, "token create NAME ROLE HOURS"); err != nil {
		return err
	}
	h, err := parseInt(args[2], 1, 24*365, "HOURS")
	if err != nil {
		return err
	}
	var res api.TokenCreatedResponse
	if err := s.Client.Do(ctx, "POST", "/v1/tokens", api.TokenCreateRequest{Name: args[0], Role: roleOf(args[1]), TTLHours: h}, &res, nil); err != nil {
		return err
	}
	if err := checkToken(res.Token); err != nil {
		return fmt.Errorf("the server sent a token this client will not print: %w", err)
	}
	s.outf("token %s (expires %s), shown once:\n%s\n", safe(res.Info.ID), ts(res.Info.Expires), res.Token)
	return nil
}

func (s *Shell) tokenRevoke(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 1, "token revoke ID"); err != nil {
		return err
	}
	if err := checkName(args[0]); err != nil {
		return err
	}
	return s.Client.Do(ctx, "DELETE", "/v1/tokens/"+seg(args[0]), nil, nil, nil)
}

// licenseAckClock says that the system clock is right after the guard found it behind the highest time it had seen. It asks first at a terminal:
// it makes the clock the new reference, so a clock that is wrong stays wrong from then on.
func (s *Shell) licenseAckClock(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 0, "license ack-clock"); err != nil {
		return err
	}
	if err := s.confirm("This says the SBC's clock is right and ends the clock warning (or the free-tier lock): check the clock first."); err != nil {
		return err
	}
	var res api.ClockAckResponse
	if err := s.Client.Do(ctx, "POST", "/v1/license/clock/ack", nil, &res, nil); err != nil {
		return err
	}
	s.outln("asked: the license state is refreshed within a minute; look at show status")
	return nil
}

// seg is a name as one segment of a path, escaped once. The caller has checked it with checkName.
func seg(name string) string { return url.PathEscape(name) }

// checkName refuses what is not a name before it goes into a path.
func checkName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("%q is not a name", name)
	}
	return nil
}

// checkToken accepts only what a token is made of, so that nothing else can reach the terminal through it.
func checkToken(t string) error {
	if t == "" || len(t) > 512 {
		return errors.New("empty or too long")
	}
	for _, r := range t {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("._~-+/=", r) {
			return errors.New("it holds a character a token does not")
		}
	}
	return nil
}

func (s *Shell) showAlarms(ctx context.Context, args []string, _ string) error {
	n := 5
	if len(args) > 1 {
		return errors.New("usage: show alarms [HISTORY]")
	}
	if len(args) == 1 {
		var err error
		if n, err = parseInt(args[0], 0, 500, "HISTORY"); err != nil {
			return err
		}
	}
	var a api.AlarmsResponse
	raw, err := s.get(ctx, fmt.Sprintf("/v1/alarms?history=%d", n), &a)
	if err != nil {
		return err
	}
	if s.JSON {
		s.printRaw(raw)
		return nil
	}
	if len(a.Active) == 0 {
		s.outln("no active alarms")
	} else {
		w := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "NUMBER\tSEVERITY\tALARM\tSINCE\tACK\tDETAIL")
		for _, x := range a.Active {
			ack := "-"
			if x.Acked {
				ack = safe(x.AckedBy)
			}
			id := x.ID
			if x.Key != "" {
				id += " " + x.Key
			}
			_, _ = fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", x.Seq, safe(x.Severity), safe(id), ts(x.Raised), ack, safe(x.Detail))
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	if len(a.History) > 0 {
		s.outln("cleared:")
		w := tabwriter.NewWriter(s.Out, 0, 4, 2, ' ', 0)
		for _, x := range a.History {
			cleared := time.Time{}
			if x.Cleared != nil {
				cleared = *x.Cleared
			}
			id := x.ID
			if x.Key != "" {
				id += " " + x.Key
			}
			_, _ = fmt.Fprintf(w, "  %d\t%s\t%s\t%s to %s\n", x.Seq, safe(x.Severity), safe(id), ts(x.Raised), ts(cleared))
		}
		return w.Flush()
	}
	return nil
}

func (s *Shell) alarmAck(ctx context.Context, args []string, _ string) error {
	if err := usage(args, 1, "alarm ack NUMBER"); err != nil {
		return err
	}
	n, err := parseInt(args[0], 1, 1<<31-1, "NUMBER")
	if err != nil {
		return err
	}
	return s.Client.Do(ctx, "POST", fmt.Sprintf("/v1/alarms/%d/ack", n), nil, nil, nil)
}
