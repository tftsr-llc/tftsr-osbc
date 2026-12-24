// SPDX-License-Identifier: AGPL-3.0-only

// Package auth is the management plane's identity layer (docs/API.md): local users with password hashes, fixed roles and their
// permissions, login lockout, session tokens and long-lived API tokens. It decides who a request is and what the role may do; the API
// layer decides what each route needs and writes the audit record.
package auth

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Role is a fixed set of permissions.
type Role string

// The roles.
const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
	RoleAuditor  Role = "auditor"
)

// Permission is what a route asks of a role.
type Permission string

// The permissions.
const (
	PermStatusRead   Permission = "status.read"
	PermConfigRead   Permission = "config.read"
	PermConfigEdit   Permission = "config.edit"
	PermConfigCommit Permission = "config.commit"
	PermUsersManage  Permission = "users.manage"
	PermAuditRead    Permission = "audit.read"
	// PermLicenseManage is what an administrator may do about the license (acknowledging a clock rollback).
	PermLicenseManage Permission = "license.manage"
	// PermMaintenance is quiescing the SBC and taking it back into service (docs/MAINTENANCE.md): a quiesced SBC refuses emergency calls.
	PermMaintenance Permission = "maintenance.manage"
	// PermMaintenanceRead is seeing whether the SBC is quiesced: every role has it.
	PermMaintenanceRead Permission = "maintenance.read"
	// PermRecordingsManage is starting and ending the recording of a call (docs/SIPREC.md): a recording copies what the parties say to a recording server.
	PermRecordingsManage Permission = "recordings.manage"
	// PermRecordingsRead is seeing which calls are being recorded, and where.
	PermRecordingsRead Permission = "recordings.read"
	// PermCDRRead is seeing the call detail records (docs/CDR.md). A role that does not also have PermCDRExport sees the numbers masked, and cannot search by number.
	PermCDRRead Permission = "cdr.read"
	// PermCDRExport is taking the call detail records out as a file, with the numbers as they are: every export is an audit record.
	PermCDRExport Permission = "cdr.export"
	// PermTrace is starting a SIP trace and reading what it caught (docs/TRACE.md): the messages name the people of the calls. Each trace is an audit record.
	PermTrace Permission = "trace.manage"
	// PermUpgrade is staging a release image on the host and asking the root helper to verify or install it (docs/UPGRADE.md): it replaces the software of an
	// emergency call system, so only an administrator has it.
	PermUpgrade Permission = "upgrade.manage"
	// PermSupport is making a support bundle and taking it away (docs/SUPPORT-BUNDLE.md): it holds everything of the SBC but its secrets, so only an administrator has it.
	PermSupport Permission = "support.manage"
	// PermSSOManage is the settings of single sign-on (docs/SSO.md): who may sign in to the management plane, and with which role, is decided there.
	PermSSOManage Permission = "sso.manage"
	// PermFiles is putting certificates, keys and credentials on the host (docs/GUI.md, "Files") and reading the GUID of its BMC: admin only.
	PermFiles Permission = "files.manage"
	// PermConsoleFiles is taking away what the console of the SBC made, captures and encrypted backups (docs/CONSOLE.md): admin only.
	PermConsoleFiles Permission = "console.files"
	// PermAlarmAck is what an operator may do about an alarm: say that they have seen it.
	PermAlarmAck Permission = "alarms.ack"
)

var rolePermissions = map[Role]map[Permission]bool{
	RoleViewer:   {PermStatusRead: true, PermConfigRead: true, PermMaintenanceRead: true, PermCDRRead: true},
	RoleOperator: {PermStatusRead: true, PermConfigRead: true, PermConfigEdit: true, PermAlarmAck: true, PermMaintenanceRead: true, PermRecordingsRead: true, PermCDRRead: true, PermCDRExport: true, PermTrace: true},
	RoleAdmin: {PermStatusRead: true, PermConfigRead: true, PermConfigEdit: true, PermConfigCommit: true,
		PermUsersManage: true, PermAuditRead: true, PermLicenseManage: true, PermAlarmAck: true, PermMaintenance: true, PermMaintenanceRead: true, PermRecordingsRead: true, PermRecordingsManage: true, PermCDRRead: true, PermCDRExport: true, PermUpgrade: true, PermFiles: true, PermSSOManage: true, PermTrace: true, PermConsoleFiles: true, PermSupport: true},
	RoleAuditor: {PermAuditRead: true, PermMaintenanceRead: true},
}

// Valid reports whether r is one of the roles.
func (r Role) Valid() bool { _, ok := rolePermissions[r]; return ok }

// Has reports whether the role carries the permission. An unknown role carries none.
func (r Role) Has(p Permission) bool { return rolePermissions[r][p] }

// Permissions lists the role's permissions in name order.
func (r Role) Permissions() []Permission {
	out := make([]Permission, 0, len(rolePermissions[r]))
	for p := range rolePermissions[r] {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Includes reports whether r carries every permission of o: a user may hand out only a role that r includes.
func (r Role) Includes(o Role) bool {
	if !r.Valid() || !o.Valid() {
		return false
	}
	for p := range rolePermissions[o] {
		if !rolePermissions[r][p] {
			return false
		}
	}
	return true
}

// Limits and defaults.
const (
	// DefaultIterations is the PBKDF2-HMAC-SHA512 work factor of a new password hash (OWASP's recommendation for SHA-512).
	DefaultIterations = 210000
	// MinIterations is the least a stored hash may claim, MaxIterations the most (a store that says more would make one login take
	// minutes of CPU). A hash made with another count than the store's current one is made again at the next login.
	MinIterations = 1000
	MaxIterations = 10 * DefaultIterations

	MinPasswordLen = 12
	MaxPasswordLen = 128
)

var (
	// ErrInvalidCredentials is the one answer for a wrong password and an unknown user.
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
	// ErrLocked is the answer while too many logins failed, for a user that exists or not.
	ErrLocked = errors.New("auth: too many failed logins, try again later")
	// ErrInvalidToken is the answer for any token that is not valid now.
	ErrInvalidToken = errors.New("auth: invalid token")
	// ErrBusy is the answer while too many logins from one address are already running.
	ErrBusy = errors.New("auth: too many logins from this address at once")
	// ErrRateLimited is the answer when an address has started too many logins or password changes this minute.
	ErrRateLimited = errors.New("auth: too many logins from this address this minute")
	// ErrForbidden is the answer to a management call from a principal that may not make it.
	ErrForbidden = errors.New("auth: not permitted")
	// ErrExists, ErrNotFound, ErrLastAdmin and ErrRoleTooHigh are the user-management refusals.
	ErrExists      = errors.New("auth: the user exists")
	ErrNotFound    = errors.New("auth: no such user")
	ErrLastAdmin   = errors.New("auth: the last administrator cannot be removed or demoted")
	ErrRoleTooHigh = errors.New("auth: a role cannot be above the one that hands it out")
)

// InvalidError is a value the caller sent that is not acceptable (a bad name, a password the policy refuses, an unknown role): the API
// answers it with 400, unlike a refusal of the caller itself.
type InvalidError struct{ Msg string }

func (e *InvalidError) Error() string { return "auth: " + e.Msg }

func invalid(format string, args ...any) error {
	return &InvalidError{Msg: fmt.Sprintf(format, args...)}
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)

// CheckName applies the rule for the names of users.
func CheckName(n string) error { return checkName(n) }

func checkName(n string) error {
	if !nameRe.MatchString(n) {
		return invalid("a user name is 2 to 32 characters, lower case letters, digits, '_' and '-', starting with a letter")
	}
	return nil
}

// A short list of what people choose when the length rule is all that stops them. A password whose letters are one of the bases, or that
// starts with one and has at most seven more characters (a year, a "!"), is refused too.
var commonPasswords = map[string]bool{
	"password1234": true, "123456789012": true, "qwertyuiop12": true, "passwordpassword": true, "letmein123456": true,
	"administrator": true, "welcome12345": true, "changeme1234": true, "iloveyou1234": true, "1234567890123": true,
	"abcdefghijkl": true, "qwertyuiopasdf": true, "000000000000": true, "111111111111": true, "123123123123": true,
}

var commonBases = []string{"password", "administrator", "qwertyuiop", "welcome", "changeme", "letmein", "iloveyou", "admin", "secret", "football", "monkey"}

// CheckPassword applies the password policy: 12 to 128 characters (not bytes) without control or separator characters, not the user name
// or containing it, not one character repeated, not a common password. The text is used as given: a client that can send the same
// password in two Unicode forms (NFC and NFD) should send NFC.
func CheckPassword(user, pw string) error {
	if !utf8.ValidString(pw) {
		return invalid("the password is not valid text")
	}
	n := utf8.RuneCountInString(pw)
	if n < MinPasswordLen || n > MaxPasswordLen {
		return invalid("a password is %d to %d characters", MinPasswordLen, MaxPasswordLen)
	}
	var letters strings.Builder
	for _, c := range pw {
		if unicode.IsControl(c) || c == 0x2028 || c == 0x2029 {
			return invalid("a password cannot hold a control or separator character")
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			letters.WriteRune(unicode.ToLower(c))
		}
	}
	lower := strings.ToLower(pw)
	if len(user) >= 3 && strings.Contains(lower, strings.ToLower(user)) {
		return invalid("a password cannot contain the user name")
	}
	first := []rune(pw)[0]
	same := true
	for _, c := range pw {
		if c != first {
			same = false
			break
		}
	}
	if same {
		return invalid("a password cannot be one character repeated")
	}
	if commonPasswords[lower] {
		return invalid("that password is too common")
	}
	for _, b := range commonBases {
		if letters.String() == b || (strings.HasPrefix(lower, b) && len(lower) <= len(b)+7) {
			return invalid("that password is too common")
		}
	}
	return nil
}
