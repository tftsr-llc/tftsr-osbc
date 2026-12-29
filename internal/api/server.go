// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log/service"
	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
	"github.com/tftsr-llc/tftsr-osbc/internal/metricshist"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpagent"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgradeweb"
)

const (
	maxBody = 1 << 20
	// The audit records of refusals and failures are written within budgets a minute, one per kind, each with a limit per source (or per
	// actor) and a global one, so that one caller cannot hide another's records behind its own flood and a flood cannot fill the log. What
	// is left out is counted and written as one "access.denied.suppressed" record, naming the loudest source. A successful login and a
	// change that was carried out are always recorded.
	preSource, preGlobal      = 10, 40  // refused before authentication: a source outside the list, a missing or invalid token
	loginSource, loginGlobal  = 10, 40  // failed logins
	authedActor, authedGlobal = 30, 120 // refusals and failures of authenticated callers
	readsActor, readsGlobal   = 60, 240 // audited reads that succeeded (listings of users, tokens, the audit log)
	// exports of the configuration are audited too, in a budget of their own: a role that may only read the configuration must not be able to use
	// up the one the administrators' listings are recorded in.
	exportsActor, exportsGlobal = 60, 240
	maxBudgetKeys               = 4096
	// verifyEvery is the least time between two verifications of the audit log, which reads all of it.
	verifyEvery = 5 * time.Second
	// listEvery is the least time between two reads of the audit log's records (each one verifies the whole log).
	listEvery = time.Second
)

// AuthMode says what a route needs of the caller.
type AuthMode int

// The authentication modes.
const (
	// AuthNone is for the routes anybody may call (login, the OpenAPI document, the offer of the source).
	AuthNone AuthMode = iota
	// AuthToken is for a valid token, even of a user who still has to change the password (the change itself, logout, who am I).
	AuthToken
	// AuthPermission is for a valid token whose role holds the route's permission and whose user has no password change pending.
	AuthPermission
)

// Handler does a route's work. It returns the response value (nil answers 204 No Content) or an error: an *Error, or one of the auth
// package's, which are mapped to a status.
type Handler func(c *Call) (any, error)

// longRunningWrite is the write deadline of a LongRunning route: longer than the whole of an apply (osbc-apply.service allows 30 minutes: the network, the check,
// the sidecars and the restarts, and again on the previous files), and so longer than the 31 minutes the spool waits for the answer.
const longRunningWrite = 32 * time.Minute

// Route is one entry of the route table: the source of the mux's routes, of the permission checks and of the OpenAPI document.
type Route struct {
	Method      string
	Path        string // a ServeMux path pattern: /v1/users/{name}
	OperationID string
	Summary     string
	Auth        AuthMode
	Permission  auth.Permission // for AuthPermission
	Request     any             // a zero value of the request body's type, nil for none
	NoBody      bool            // the body may be left out: it is then the zero value
	Response    any             // a zero value of the response body's type, nil for none (204)
	Status      int             // the success status, 200 when zero
	Audited     bool            // every call, success or failure, is an audit record
	Handler     Handler
	// MaxBody, when set, is the largest request body the route takes, in place of maxBody (the import of a document that may be larger).
	MaxBody int64
	// CheckBody, when set, looks at the raw body before it is decoded (a check the decoder cannot make, such as a key given twice).
	CheckBody func(raw []byte) error
	// LongRunning gives the response a longer write deadline (longRunningWrite): the handler may take minutes (a commit checks and restarts a service).
	LongRunning bool
	// RestoresService marks a change that puts the SBC back into service: it is never held up by the write limit or by an audit log
	// that cannot take records, which would leave the SBC refusing calls.
	RestoresService bool
}

// Call is what a handler gets.
type Call struct {
	R      *http.Request
	P      auth.Principal
	Body   any    // a pointer to the decoded Request value, nil when the route takes none
	Source string // the client address as the lockout and the audit log see it
	Token  string // the bearer token of this request

	srv       *Server
	skipAudit bool   // the call changed nothing and is not worth a record (a logout by an API token)
	failed    string // set by a handler that answered with a redirect but whose call failed: the audit record says so
	actor     string
	role      string
	target    string
	detail    map[string]string
}

// mustRecord says whether a call of the route is refused when it cannot be recorded: every change, and the reads that name the people of the calls.
func mustRecord(rt Route) bool {
	return rt.Method != http.MethodGet || rt.OperationID == "cdrs.export" || rt.OperationID == "trace.call" || rt.OperationID == "console.files.download" || rt.OperationID == "support.download"
}

// Note adds a detail to the audit record of the call. Never put a secret in one (the audit log masks by name, but do not rely on it).
func (c *Call) Note(k, v string) {
	if c.detail == nil {
		c.detail = map[string]string{}
	}
	c.detail[k] = v
}

// Fail says the call failed although the handler answers normally (a redirect to the login page with a reason): the audit record is a denial.
func (c *Call) Fail(reason string) { c.failed = reason }

// Target names what the call is about in the audit record.
func (c *Call) Target(t string) { c.target = t }

// Actor names the caller in the audit record when the principal is not known yet (a login).
func (c *Call) Actor(name string) { c.actor = name }

// Error is an answer that is not a success.
type Error struct {
	Status     int    `json:"-"`
	RetryAfter int    `json:"-"` // seconds, for a 429
	Code       string `json:"code"`
	Message    string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func errf(status int, code, format string, args ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

// ErrorBody is the body of every error answer.
type ErrorBody struct {
	Error Error `json:"error"`
}

// safeFilename is what a download may be named: the service names its own files, and a name outside this is not offered.
var safeFilename = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// Deps is what the server needs.
type Deps struct {
	Auth     *auth.Store
	Audit    *audit.Log
	AuditDir string
	AuditKey []byte
	// Allow lists the networks the management plane answers; a request from anywhere else is refused before anything else happens. It
	// must not be empty.
	Allow   []netip.Prefix
	Version string
	// GUI, when set, serves the web interface at "/" and "/ui/" (GET and HEAD), behind the same access list; nil serves none.
	GUI http.Handler
	// SourceURL is where the source of this build is offered (AGPL-3.0-only, section 13); empty means buildinfo.SourceURL.
	SourceURL string
	Logf      func(format string, args ...any)
	Now       func() time.Time
	// Extra routes (the configuration's) are added to the table.
	Extra []Route
	// AuditForward, when set, says how the forwarding of the audit log to a collector is doing (shown by the status route).
	AuditForward func() ForwardStatus
	// License, when set, says where the host's license stands (shown by the status route).
	License func() LicenseStatus
	// Calls, when set, gives the published list of the calls that are up (osbc-sigstatus); an error says there is no current one.
	Calls func() (sigstatus.Dialogs, error)
	// HeldSessions, when set, gives the published list of the media relay's sessions without a dialog that stay (osbc-reaper).
	HeldSessions func() (relay.HeldList, error)
	// Signalling, when set, gives the published state of the signalling service and the media relay (osbc-sigstatus); an error says there is
	// no current one. TLSTrunks, when set, names the TLS trunks of the running configuration.
	Signalling func() (sigstatus.Status, error)
	// HA, when set, gives the conditions the HA service published, and whether the running configuration has an HA pair at all; an error says there is no
	// current status. The alarms of the service are raised from it (ha.*), and a status that is not current is itself an alarm.
	HA func() (conds []alarm.Condition, configured bool, err error)
	// Upgrade, when set, stages release images and leaves requests for the root helper that upgrades the host (internal/upgradeweb); nil serves no upgrade routes.
	Upgrade *upgradeweb.Stager
	// Files, when set, puts certificates, keys and credentials on the host and lists them (the root helper osbc-files); nil serves no file routes. FileInUse says whether a
	// configuration (running or candidate) names the path, so that a file in use is not removed. HostInterfaces lists the host's links (the real ones when nil).
	Files FileHelper
	// FilesNet is the helper that reads the peer's BMC over the network (osbc-files -net): the other one has no network.
	FilesNet       FileHelper
	FileInUse      func(path string) bool
	HostInterfaces func() ([]HostInterface, error)
	// ChannelsFile is the channels file the service reads at its start, and ChannelsDir the folder its files are in (/etc/osbc-api when empty).
	ChannelsFile string
	ChannelsDir  string
	// ChannelsState is the folder where the channels keep what lasts over a restart (the SNMP engine states).
	ChannelsState string
	// Role, when set, gives the role this node has in its pair ("active", "standby", ...) and whether the running configuration has a pair at all; an error says the
	// role is not known (no current status). The overview shows it.
	Role func() (role string, configured bool, err error)
	// HAInfo, when set, gives the overview the pair's state (the peer, the paths, the switchover); a node that is not in a pair answers with Configured false.
	HAInfo func() HAInfo
	// ConfigWarnings, when set, gives the warnings of the running configuration: the status and the overview show those that ask for a change.
	ConfigWarnings func() []config.Warning
	// Replica, when set, gives the alarms of the replication of the configuration (the active node's pushes to the standby).
	Replica func() []alarm.Condition
	// I3, when set, gives the status of the i3 logging service and whether the running configuration has i3 logging at all: the i3log.* alarms.
	I3 func() (st service.Status, configured bool, err error)
	// MSRP, when set, gives the status of the MSRP relay and whether the running configuration has one: the msrp.* alarms and metrics.
	MSRP      func() (st msrp.Status, configured bool, err error)
	TLSTrunks func() []string
	// NamedHosts, when set, gives the host names of the running configuration that calls go to or may come from: the alarms of DNS.
	NamedHosts func() []NamedHost
	// GrafanaURL, when set, gives monitoring.grafana_url of the running configuration (empty when there is none): the dashboards route says it, so that the page knows where the
	// Grafana is. It is checked again before it is given on.
	GrafanaURL func() string
	// DemoHistory, when set, says whether the running configuration asks for the demo history (monitoring.demo_history): generic example numbers in the charts' history,
	// put there at the next sample and taken out again when it is off. Nil means no. It changes nothing but the history of the charts (see metricshist/demo.go).
	DemoHistory func() bool
	// CRL, when set, says which TLS contexts of the running configuration have addresses for revocation lists, and Reapply makes the running configuration
	// live again (with the lists that are good now): see crlalarm.go.
	CRLContexts func() []string
	CRLFetch    func() (crl.FetchStatus, error)
	CRLInstall  func() (crl.InstallStatus, error)
	// OCSPCerts names the pinned certificates of the running configuration ("<context>/<file>"), and OCSPInstall reads what the installer published.
	OCSPCerts   func() []string
	OCSPInstall func() (ocsp.InstallStatusDoc, error)
	Reapply     func(reason string) (bool, error)
	// SNMPApply sets up the SNMPv3 agent alone from the running configuration and the password files (false with no error: not now, a change is unfinished), and
	// SNMPRevision tells one running configuration from another.
	SNMPApply    func() (bool, error)
	SNMPRevision func() string
	// Alarms, when set, is the alarm engine: the alarms routes list and acknowledge its alarms.
	Alarms *alarm.Engine
	// CertLacks, when set, gives the management address of the pair when the certificate in use does not name it, and "" otherwise: the alarm tls.cert.name.
	CertLacks func() string
	// BootOpen, when set, says that the lockdown of the system found a boot menu it does not know and left it open: the alarm system.boot.open.
	BootOpen func() bool
	// NotChecked, when set, gives what the last lockdown of a closed system could not check or close: the alarm system.close.unchecked.
	NotChecked func() []string
	// ConsoleRecords, when set, gives what keeps the records of the console out of the audit log: the alarm audit.console.records.
	ConsoleRecords func() []string
	// NotTakenBack, when set, gives what is left of a change of the console that could not be taken back: the alarm config.takeback.failed.
	NotTakenBack func() []string
	// RevertWaiting, when set, says why the automatic way back of a commit has not happened yet (cfgstore.Store.RevertWaiting): the alarm config.revert.waits.
	RevertWaiting func() (string, bool)
	// ServicesStale, when set, says whether services were left on other files than the installed ones (not while a restart is under way: the alarm
	// config.services.stale), and whether the media relay is, or may be, one of them, which a commit or a rollback asks about for the audio (keepcalls.Alarm).
	ServicesStale func() (bool, bool)
	// ConsoleWaits, when set, says which change of the console has not come to its end ("": none). Its earlier files may go back, so nobody else changes them meanwhile.
	ConsoleWaits func() string
	// UpgradeWaits, when set, says which change of the console has to end before this node is upgraded ("": none, or one that could not be taken back).
	UpgradeWaits func() string
	// ServedCert is the certificate, with its chain, that the service serves until it is started again: the alarms tls.cert.web.* follow its end.
	ServedCert tls.Certificate
	// DiskPaths are the directories whose filesystems are watched for being full (the state directory, the log directory): see diskalarm.go.
	DiskPaths []DiskPath
	// diskStatfs replaces the reading of a filesystem (tests only).
	diskStatfs func(path string) (diskUse, error)
	// ConsoleFiles, when set, is what the console of this node made for a person to take away.
	ConsoleFiles ConsoleFiles
	// AdminKeys, when set, is the SSH keys of osbcadmin on this node.
	AdminKeys AdminKeyStore
	// SSHKeyUse, when set, gives the last login on this node with each SSH key, by its fingerprint.
	SSHKeyUse func() map[string]time.Time
	// AckClock, when set, asks the helper that keeps the license clock guard to acknowledge a clock rollback for the user by (the helper is another
	// process: the request is carried out within a minute or so).
	AckClock func(by string) error
	// Maintenance, when set, quiesces the SBC through its root helper.
	Maintenance *Maintenance
	// Switchover, when set, asks the HA service of this node to hand the role to the standby (a *SwitchRefused is its refusal with the reason).
	Switchover func(ctx context.Context) error
	// AudioAtRisk, when set, is what a restart of the media relay of this node would cost in live audio now.
	AudioAtRisk func() ha.AudioLoss
	// SwitchoverConfirmed is Switchover with the phrase that a person typed, which the refusal named: calls lose their audio by it.
	SwitchoverConfirmed func(ctx context.Context, phrase string) error
	// Takeover, when set, tells the HA service of this node, a standby, that a person said that the other node is powered off (refusals as for Switchover).
	Takeover func(ctx context.Context) error
	// PeerMaintenance, when set, asks the standby of the pair, through the HA service's relay, to quiesce (with the answer code) or to resume: action is "quiesce" or
	// "resume". Its refusal is a *replica.PeerRefused, and no answer from it replica.ErrPeerUnreachable. Only the active node's service asks it (maintpeer.go).
	PeerMaintenance func(ctx context.Context, action string, code int) error
	// SIPREC, when set, gives the status of the recording client and whether the running configuration has a siprec section: the siprec.* alarms.
	SIPREC func() (st siprec.ServiceStatus, configured bool, err error)
	// SNMP, when set, gives the status of the SNMPv3 agent and whether the running configuration has an snmp section: the snmp.* alarms and metrics. SNMPTrunks gives the
	// trunks of the running configuration for the state the agent answers with (snmp.go).
	SNMP       func() (st snmpagent.Status, configured bool, err error)
	SNMPTrunks func() []SNMPTrunk
	// SSO, when set, is single sign-on (internal/sso): the sign-in routes and the settings routes use it; nil serves a login page with no provider.
	SSO SSO
	// Recorder, when set, gives the recording client (docs/SIPREC.md) that the recordings routes ask, or nil when the running configuration has no siprec
	// section (it is asked for each request: the configuration changes while the service runs).
	Recorder func() Recorder
	// CDR, when set, gives the stores of the call detail records (docs/CDR.md) that the cdrs routes read: this node's first, then the copy of the other node's. Nil, or
	// an empty list, is an SBC that makes none.
	CDR func() []*cdr.Store
	// CDRStatus, when set, gives what the CDR service published (its store cannot be written, its queue cannot be read): the cdr.* alarms.
	CDRStatus func() (cdr.Status, error)
	// MediaFilter, when set, gives whether the running configuration closes a media address and what osbc-mediafw saw: the media.dropped and media.filter alarms.
	MediaFilter func() (wanted bool, st mediafw.Status, err error)
	// Trace, when set, is the trace service (docs/TRACE.md), and IsTrunk says whether the running configuration has a trunk of the name.
	Trace   Tracer
	IsTrunk func(name string) bool
	// Support, when set, asks the root helper for the encrypted support bundle and hands it out (docs/SUPPORT-BUNDLE.md).
	Support *support.Client
	// Freeze, when set, says whether the configuration is frozen by an upgrade, and lifts that for a while (internal/freeze).
	Freeze Freezer
}

// LicenseStatus is the host's license as the status route shows it. State is free, active, grace, expired, support_ended, build_grace, build_not_covered or clock_locked.
type LicenseStatus struct {
	State        string
	Edition      string
	MaxSessions  int
	Unlimited    bool
	Expires      time.Time
	GraceEnds    time.Time
	UpdatesUntil time.Time
	// Clock is what the clock-rollback guard says; nil while the clock is fine and was never acknowledged.
	Clock *ClockStatus
	// TimeSources is what the check of the time configuration says; nil when it is fine, or when the license does not depend on the clock.
	TimeSources *TimeSourcesStatus
}

// TimeSourcesStatus is the check of the time sources as the status route shows it: State is unexpected (a source that is not allowed, or a way to get
// one, named in Offending), missing or not_checked.
type TimeSourcesStatus struct {
	State     string
	Offending []string
}

// ClockStatus is the guard's verdict as the status route shows it. Mode is ok, rollback or locked.
type ClockStatus struct {
	Mode             string
	Since            time.Time
	GraceEnds        time.Time
	BehindSeconds    int64
	GraceUsedSeconds int64
	Tampered         bool
	NoLock           bool // the clock decides no licensed feature on this host (a perpetual license, or nothing licensed to take): nothing is switched off
	AckedAt          time.Time
	AckedBy          string
}

// ForwardStatus is what the status route says about the forwarding of the audit log. Error is the forwarder's own text and stays out of the
// answer (it names addresses); the answer says only that forwarding is failing.
type ForwardStatus struct {
	Acked     uint64
	Head      uint64
	Connected bool
	Error     string
}

type window struct {
	start time.Time
	n     int
}

// budget limits how many audit records of one kind are written a minute: perKey for one source or actor, global for all. What is not
// written is counted, with the count per key.
type budget struct {
	kind           string
	perKey, global int
	g              window
	keys           map[string]*window
	supp           int
	keySupp        map[string]int
}

func newBudget(kind string, perKey, global int) budget {
	return budget{kind: kind, perKey: perKey, global: global, keys: map[string]*window{}, keySupp: map[string]int{}}
}

// summary is what was left out of a budget.
type summary struct {
	kind  string
	count int
	top   string
}

// take returns what was left out and starts counting again. The caller holds s.mu.
func (b *budget) take() *summary {
	if b.supp == 0 {
		return nil
	}
	sm := &summary{kind: b.kind, count: b.supp}
	for k, n := range b.keySupp {
		if k != "" && (sm.top == "" || n > b.keySupp[sm.top] || (n == b.keySupp[sm.top] && k < sm.top)) {
			sm.top = k
		}
	}
	b.supp, b.keySupp = 0, map[string]int{}
	return sm
}

// Server is the management plane's http.Handler.
type Server struct {
	deps   Deps
	routes []Route
	mux    *http.ServeMux
	doc    []byte

	inflight sync.WaitGroup
	download sync.Mutex // held while a file is downloaded

	bundle   sync.Mutex // held while a support bundle is downloaded
	teller   teller     // records the ends of the support bundles
	mu       sync.Mutex
	pre      budget // refusals before authentication
	logins   budget // failed logins
	authed   budget // refusals and failures of authenticated callers
	reads    budget // audited reads that succeeded
	exports  budget // audited exports of the configuration that succeeded
	lastCall map[string]time.Time
	writes   map[string]*bucket // the changes each authenticated caller may still make
	started  time.Time          // when this server was made: the start of the counters of the OTLP metrics
	sig      sigTracker
	i3       i3Run
	msrpAl   msrpRun
	siprecAl siprecRun
	snmpAl   snmpRun
	snmpTake snmpTake
	// snmpLast is when each trunk was last found up, for the state of the SNMPv3 agent (used by its publisher alone).
	snmpLast map[string]time.Time
	cdrAl    cdrRun
	crlAl    crlTracker
	bg       sync.WaitGroup // work started by the alarm sync (the configuration applied again for the lists)
	authAl   authTracker
	disk     diskTracker
	hist     *metricshist.Sampler // the numbers the charts of the Metrics page show, kept in memory

	peerBusy sync.Mutex // one command at a time to the standby
}

// A caller may make writeBurst changes at once, then one more every writeRefill (60 a minute): far more than a person or a script that
// manages an SBC needs, far less than a leaked token could do to the configuration, the users and the licence with a loop.
const (
	writeBurst  = 30
	writeRefill = time.Second
)

// limitedWrite says whether the route counts against the caller's allowance of changes: a change by an authenticated caller. A logout only
// ends the caller's own session, the revocation of a token must never be starved by the token being revoked, and a login has limits of its own.
func limitedWrite(rt Route) bool {
	return rt.Auth != AuthNone && rt.Method != http.MethodGet && rt.Method != http.MethodHead && rt.OperationID != "logout" && rt.OperationID != "tokens.revoke"
}

// writeKey names whose allowance a change spends: an API token has its own (a leaked token of a user must not use up what the user's
// own session, or the user's other tokens, may do, above all the revocation of the leaked token), a session is the user's.
func writeKey(p auth.Principal) string {
	if p.Kind == "api" && p.TokenID != "" {
		return "api:" + p.TokenID
	}
	return "user:" + p.Name
}

type bucket struct {
	tokens float64
	last   time.Time
}

// takeWrite spends one change of the caller's allowance. When there is none it answers how long until there is.
func (s *Server) takeWrite(actor string) (time.Duration, bool) {
	now := s.deps.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.writes[actor]
	if b == nil {
		b = &bucket{tokens: writeBurst, last: now}
		s.writes[actor] = b
	}
	if el := now.Sub(b.last); el > 0 {
		b.tokens += float64(el) / float64(writeRefill)
		if b.tokens > writeBurst {
			b.tokens = writeBurst
		}
	}
	b.last = now
	if b.tokens < 1 {
		return time.Duration((1 - b.tokens) * float64(writeRefill)), false
	}
	b.tokens--
	return 0, true
}

// New builds the server: the routes, the mux and the OpenAPI document. It fails when the build does not offer its source (AGPL-3.0-only,
// section 13): Deps.SourceURL, or buildinfo.SourceURL when that is empty, must pass buildinfo.CheckSource.
func New(d Deps) (*Server, error) {
	if d.SourceURL == "" {
		d.SourceURL = buildinfo.SourceURL
	}
	if err := buildinfo.CheckSource(d.SourceURL); err != nil {
		return nil, fmt.Errorf("api: this build does not offer its source (AGPL-3.0-only, section 13): %w; set buildinfo.SourceURL at link time", err)
	}
	if d.Auth == nil || d.Audit == nil || d.AuditDir == "" || len(d.AuditKey) < audit.MinKeyLen {
		return nil, errors.New("api: the server needs the user store and the audit log (with its directory and key)")
	}
	if len(d.Allow) == 0 {
		return nil, errors.New("api: the access list is empty, so no request could be served (default deny)")
	}
	if d.Logf == nil {
		d.Logf = func(string, ...any) {}
	}
	if d.Now == nil {
		d.Now = time.Now // with its monotonic reading: a wall clock that steps must not stretch or cut a window
	}
	if err := validateDiskPaths(d.DiskPaths); err != nil {
		return nil, err
	}
	s := &Server{deps: d, hist: metricshist.New(), mux: http.NewServeMux(), lastCall: map[string]time.Time{}, writes: map[string]*bucket{}, started: d.Now(),
		pre: newBudget("pre-authentication refusals", preSource, preGlobal), logins: newBudget("failed logins", loginSource, loginGlobal),
		authed: newBudget("refusals to authenticated callers", authedActor, authedGlobal), reads: newBudget("audited reads", readsActor, readsGlobal), exports: newBudget("audited exports", exportsActor, exportsGlobal)}
	s.disk = diskTracker{paths: d.DiskPaths, statfs: realStatfs, logf: d.Logf}
	if d.diskStatfs != nil {
		s.disk.statfs = d.diskStatfs
	}
	s.routes = append(append(append(append(append(append(append(append(append(append(append(append(append(append(append(append(append(append(append(s.baseRoutes(), s.mibRoutes()...), s.sshKeyRoutes()...), append(s.adminKeyRoutes(), s.consoleFileRoutes()...)...), s.alarmRoutes()...), s.metricsRoutes()...), s.historyRoutes()...), s.dashboardRoutes()...), append(s.maintenanceRoutes(), s.mediaSessionRoutes()...)...), s.peerMaintenanceRoutes()...), s.cdrRoutes()...), s.traceRoutes()...), s.freezeRoutes()...), s.recordingRoutes()...), s.haRoutes()...), s.overviewRoutes()...), s.upgradeRoutes()...), append(s.filesRoutes(), s.supportRoutes()...)...), s.ssoRoutes()...), d.Extra...)
	seen := map[string]bool{}
	for _, rt := range s.routes {
		if err := checkRoute(rt); err != nil {
			return nil, err
		}
		key := rt.Method + " " + rt.Path
		if seen[key] || seen[rt.OperationID] {
			return nil, fmt.Errorf("api: route %s (%s) is in the table twice", key, rt.OperationID)
		}
		seen[key], seen[rt.OperationID] = true, true
		s.mux.HandleFunc(key, s.wrap(rt))
	}
	doc, err := openAPI(s.routes, d.Version, d.SourceURL)
	if err != nil {
		return nil, err
	}
	s.doc = doc
	if d.Support != nil { // the bundles that were asked for before this service was restarted
		s.tellBundles(d.Support)
	}
	return s, nil
}

// sourceURL is where this server offers its source.
func (s *Server) sourceURL() string { return s.deps.SourceURL }

func checkRoute(rt Route) error {
	switch {
	case rt.Method == "" || !strings.HasPrefix(rt.Path, "/v1/") || rt.OperationID == "" || rt.Handler == nil:
		return fmt.Errorf("api: route %q %q is incomplete", rt.Method, rt.Path)
	case rt.Auth == AuthPermission && rt.Permission == "":
		return fmt.Errorf("api: route %s names no permission", rt.OperationID)
	case rt.Auth != AuthPermission && rt.Permission != "":
		return fmt.Errorf("api: route %s names a permission its authentication mode does not check", rt.OperationID)
	case rt.Request != nil && (rt.Method == http.MethodGet || rt.Method == http.MethodDelete):
		return fmt.Errorf("api: route %s takes a body its method cannot carry", rt.OperationID)
	}
	return nil
}

// Routes returns the route table (the conformance tests walk it).
func (s *Server) Routes() []Route { return append([]Route(nil), s.routes...) }

// ---- the pipeline --------------------------------------------------------------------------------

// clientAddr is the address the request came from, as the access list and the audit log see it. It is the connection's, never a header:
// the server terminates the connection itself.
func clientAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// sourceKey is the address in the form the lockout counts it: an IPv6 address by its /64, because one machine owns a whole /64.
func sourceKey(a netip.Addr) string {
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return a.String()
}

func (s *Server) allowed(a netip.Addr) bool {
	for _, p := range s.deps.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func headers(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("Content-Type", "application/json; charset=utf-8")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"error":{"code":"internal","message":"the response could not be built"}}`)
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

func writeError(w http.ResponseWriter, e *Error) {
	if e.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="osbc"`)
	}
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(e.RetryAfter))
	}
	writeJSON(w, e.Status, ErrorBody{Error: *e})
}

// statusOf maps what a handler returned to an answer.
func (s *Server) statusOf(err error) *Error {
	var e *Error
	var inv *auth.InvalidError
	switch {
	case errors.As(err, &e):
		return e
	case isConfigError(err):
		e, _ := configError(err)
		return e
	case errors.As(err, &inv):
		return errf(http.StatusBadRequest, "invalid", "%s", strings.TrimPrefix(inv.Error(), "auth: "))
	case errors.Is(err, auth.ErrInvalidCredentials):
		return errf(http.StatusUnauthorized, "invalid_credentials", "the user name or the password is wrong")
	case errors.Is(err, auth.ErrLocked):
		e := errf(http.StatusTooManyRequests, "locked", "too many failed logins, try again later")
		e.RetryAfter = int(auth.LockDuration / time.Second)
		return e
	case errors.Is(err, auth.ErrRateLimited):
		e := errf(http.StatusTooManyRequests, "rate_limited", "too many logins from this address this minute, try again in a minute")
		e.RetryAfter = 60
		return e
	case errors.Is(err, auth.ErrBusy):
		e := errf(http.StatusTooManyRequests, "busy", "too many logins from this address are running, try again in a moment")
		e.RetryAfter = 2
		return e
	case errors.Is(err, auth.ErrForbidden):
		return errf(http.StatusForbidden, "forbidden", "this is not permitted for you")
	case errors.Is(err, auth.ErrRoleTooHigh):
		return errf(http.StatusForbidden, "role_too_high", "a role above your own cannot be handed out or changed")
	case errors.Is(err, auth.ErrNotFound):
		return errf(http.StatusNotFound, "not_found", "no such user or token")
	case errors.Is(err, auth.ErrExists):
		return errf(http.StatusConflict, "exists", "that user exists")
	case errors.Is(err, auth.ErrLastAdmin):
		return errf(http.StatusConflict, "last_admin", "the last administrator cannot be removed or demoted")
	case errors.Is(err, auth.ErrStandby):
		return errf(http.StatusConflict, "standby", "this node is the standby of a pair: change users, passwords and API tokens on the active node (the management address reaches it)")
	}
	s.deps.Logf("api: internal error: %v", err)
	return errf(http.StatusInternalServerError, "internal", "the request failed")
}

// admit says whether one more audit record of the budget's kind may be written for the key (a source, an actor) in this minute. When a
// new minute starts and records were left out in the last one, the count is written as one record.
func (s *Server) admit(b *budget, key string) bool {
	now := s.deps.Now()
	s.mu.Lock()
	var pending *summary
	if now.Sub(b.g.start) >= time.Minute {
		pending = b.take()
		b.g = window{start: now}
		b.keys = map[string]*window{}
	}
	kw := b.keys[key]
	if kw == nil {
		if len(b.keys) >= maxBudgetKeys {
			key = "other"
			kw = b.keys[key]
		}
		if kw == nil {
			kw = &window{start: now}
			b.keys[key] = kw
		}
	}
	ok := kw.n < b.perKey && b.g.n < b.global
	if ok {
		kw.n++
		b.g.n++
	} else {
		b.supp++
		b.keySupp[key]++
	}
	s.mu.Unlock()
	s.writeSummary(pending)
	return ok
}

func (s *Server) writeSummary(sm *summary) {
	if sm == nil {
		return
	}
	d := map[string]string{"count": strconv.Itoa(sm.count), "kind": sm.kind}
	if sm.top != "" {
		d["top"] = audit.SafeText(sm.top, 64)
	}
	if _, err := s.deps.Audit.Append(audit.Event{Actor: "system", Action: "access.denied.suppressed", Result: audit.ResultDenied, Detail: d}); err != nil {
		s.deps.Logf("api: audit failed: %v", err)
	}
}

// Flush writes the counts of the records the budgets left out, now (they are otherwise written when the next minute's first record of
// the kind comes). Start calls it every minute, and the service calls it when it stops.
func (s *Server) Flush() {
	s.mu.Lock()
	var out []*summary
	for _, b := range []*budget{&s.pre, &s.logins, &s.authed, &s.reads, &s.exports} {
		if sm := b.take(); sm != nil {
			out = append(out, sm)
		}
	}
	s.mu.Unlock()
	for _, sm := range out {
		s.writeSummary(sm)
	}
}

// Start runs the once-a-minute flush until ctx ends, and flushes once more then. The channel it returns is closed when that is done.
func (s *Server) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		h := time.NewTicker(metricshist.Step) // the history of the charts
		defer h.Stop()
		s.sampleHistory()
		for {
			select {
			case <-ctx.Done():
				s.Flush()
				return
			case <-t.C:
				s.Flush()
			case <-h.C:
				s.sampleHistory()
			}
		}
	}()
	return done
}

// tooSoon limits how often a route that reads the whole audit log may run; it answers true (and does not count) when it is too soon.
func (s *Server) tooSoon(route string, every time.Duration) bool {
	now := s.deps.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.lastCall[route]; ok && now.Sub(last) < every {
		return true
	}
	s.lastCall[route] = now
	return false
}

// denial records a request refused before it was authenticated, within the budget (the rest are only counted).
func (s *Server) denial(action, source string, detail map[string]string) {
	if !s.admit(&s.pre, source) {
		return
	}
	if _, err := s.deps.Audit.Append(audit.Event{Actor: "anonymous", Source: source, Action: action, Result: audit.ResultDenied, Detail: detail}); err != nil {
		s.deps.Logf("api: audit failed: %v", err)
	}
}

// Drain waits until the requests in flight have finished, or the time is up (false). The server's stores are closed after it.
func (s *Server) Drain(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		s.inflight.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

func bearer(r *http.Request) (string, bool) {
	vs := r.Header.Values("Authorization")
	if len(vs) != 1 {
		return "", false
	}
	scheme, tok, ok := strings.Cut(vs[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" || strings.ContainsAny(tok, " \t") {
		return "", false
	}
	return tok, true
}

// ServeHTTP checks where the request comes from, and then hands it to the route.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.inflight.Add(1)
	defer s.inflight.Done()
	headers(w)
	addr, ok := clientAddr(r)
	if !ok || !s.allowed(addr) {
		src := "unknown"
		if ok {
			src = sourceKey(addr)
		}
		s.denial("access.denied", src, map[string]string{"reason": "source not in the access list"})
		writeError(w, errf(http.StatusForbidden, "forbidden_source", "this address may not use the management plane"))
		return
	}
	h, pattern := s.mux.Handler(r)
	if pattern == "" && s.deps.GUI != nil && (r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/ui/")) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		s.deps.GUI.ServeHTTP(w, r) // sets its own headers, which replace the API's
		return
	}
	if pattern == "" {
		probe := &probeWriter{header: http.Header{}}
		h.ServeHTTP(probe, r)
		if probe.status == http.StatusMethodNotAllowed {
			if a := probe.header.Get("Allow"); a != "" {
				w.Header().Set("Allow", a)
			}
			writeError(w, errf(http.StatusMethodNotAllowed, "method_not_allowed", "that method is not allowed on this path"))
			return
		}
		writeError(w, errf(http.StatusNotFound, "not_found", "no such route"))
		return
	}
	s.mux.ServeHTTP(w, r) // not h: only the mux's own ServeHTTP fills in the path values (r.PathValue)
}

// probeWriter lets the mux's own answer for an unmatched request be read (404 or 405) without being sent.
type probeWriter struct {
	header http.Header
	status int
}

func (p *probeWriter) Header() http.Header         { return p.header }
func (p *probeWriter) Write(b []byte) (int, error) { return len(b), nil }
func (p *probeWriter) WriteHeader(code int)        { p.status = code }

func contentTypeIsJSON(r *http.Request) bool {
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return false
	}
	cs, has := params["charset"]
	return !has || strings.EqualFold(cs, "utf-8")
}

// decode reads the request body into a new value of the route's request type: strictly (no unknown field, no second value) and within
// maxBody.
func decode(w http.ResponseWriter, r *http.Request, rt Route) (any, *Error) {
	if rt.Request == nil {
		if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
			return nil, errf(http.StatusBadRequest, "invalid", "this route takes no body")
		}
		return nil, nil
	}
	if rt.NoBody && r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		return newValue(rt.Request), nil
	}
	if !contentTypeIsJSON(r) {
		return nil, errf(http.StatusUnsupportedMediaType, "unsupported_media_type", "the body must be application/json")
	}
	limit := int64(maxBody)
	if rt.MaxBody > 0 {
		limit = rt.MaxBody
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, errf(http.StatusRequestEntityTooLarge, "too_large", "the body is larger than %d bytes", limit)
		}
		return nil, errf(http.StatusBadRequest, "invalid", "the body could not be read")
	}
	if rt.CheckBody != nil {
		if err := rt.CheckBody(b); err != nil {
			return nil, errf(http.StatusBadRequest, "invalid", "the body is not valid: %s", cleanMessage(err.Error(), maxMessage))
		}
	}
	v := newValue(rt.Request)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return nil, errf(http.StatusBadRequest, "invalid", "the body is not valid: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF { // a second value, or anything after the first one
		return nil, errf(http.StatusBadRequest, "invalid", "the body has more than one value or text after its value")
	}
	return v, nil
}

func (s *Server) wrap(rt Route) http.HandlerFunc {
	status := rt.Status
	if status == 0 {
		status = http.StatusOK
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if rt.LongRunning {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(longRunningWrite)) // a writer without deadlines keeps the server's
		}
		addr, _ := clientAddr(r)
		c := &Call{R: r, Source: sourceKey(addr), srv: s}
		var p auth.Principal
		if rt.Auth != AuthNone {
			tok, ok := bearer(r)
			if !ok {
				s.denial("auth.missing_token", c.Source, map[string]string{"route": rt.OperationID})
				writeError(w, errf(http.StatusUnauthorized, "unauthorized", "a bearer token is required"))
				return
			}
			var err error
			if p, err = s.deps.Auth.Authenticate(tok); err != nil {
				s.denial("auth.invalid_token", c.Source, map[string]string{"route": rt.OperationID})
				writeError(w, errf(http.StatusUnauthorized, "unauthorized", "the token is not valid"))
				return
			}
			c.P, c.Token, c.actor, c.role = p, tok, p.Name, string(p.Role)
		}
		if rt.Auth == AuthPermission {
			if p.MustChange {
				_ = s.record(c, rt, audit.ResultDenied, "password change required")
				writeError(w, errf(http.StatusForbidden, "password_change_required", "change the password first (POST /v1/password)"))
				return
			}
			if !p.Role.Has(rt.Permission) {
				_ = s.record(c, rt, audit.ResultDenied, "missing permission "+string(rt.Permission))
				writeError(w, errf(http.StatusForbidden, "forbidden", "this needs the %s permission", rt.Permission))
				return
			}
		}
		if limitedWrite(rt) && !rt.RestoresService {
			if wait, ok := s.takeWrite(writeKey(c.P)); !ok {
				_ = s.record(c, rt, audit.ResultDenied, "rate_limited")
				w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
				writeError(w, errf(http.StatusTooManyRequests, "rate_limited", "too many changes from this account, try again in a moment"))
				return
			}
		}
		if rt.OperationID == "trace.call" || rt.OperationID == "console.files.download" || rt.OperationID == "support.download" { // each call or file that is opened is a record that must be written: with no limit, one account could fill the audit log
			if wait, ok := s.takeWrite(rt.OperationID + ":" + writeKey(c.P)); !ok {
				_ = s.record(c, rt, audit.ResultDenied, "rate_limited")
				w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
				writeError(w, errf(http.StatusTooManyRequests, "rate_limited", "too much opened from this account, try again in a moment"))
				return
			}
		}
		body, derr := decode(w, r, rt)
		if derr != nil {
			writeError(w, derr)
			return
		}
		c.Body = body
		if rt.Audited && mustRecord(rt) && !rt.RestoresService {
			// nothing is changed, no export of the call records is made and no call of a trace is opened, that cannot be recorded
			if err := s.deps.Audit.Ready(); err != nil {
				s.deps.Logf("api: %v", err)
				writeError(w, errf(http.StatusServiceUnavailable, "audit_unavailable", "the audit log cannot take records, so nothing is changed"))
				return
			}
		}
		res, err := rt.Handler(c)
		if st, ok := res.(Stream); ok {
			defer func() { _ = st.Body.Close() }()
		}
		if err != nil {
			e := s.statusOf(err)
			result := audit.ResultError
			if e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden || e.Status == http.StatusTooManyRequests {
				result = audit.ResultDenied
			}
			if rt.Audited && !c.skipAudit {
				_ = s.record(c, rt, result, e.Code)
			}
			writeError(w, e)
			return
		}
		if rt.Audited && !c.skipAudit {
			result, why := audit.ResultOK, ""
			if c.failed != "" {
				result, why = audit.ResultDenied, c.failed
			}
			if aerr := s.record(c, rt, result, why); aerr != nil && mustRecord(rt) && !rt.RestoresService {
				writeError(w, errf(http.StatusInternalServerError, "audit_failed", "the request was carried out but could not be recorded"))
				return
			}
		}
		if res == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if rd, ok := res.(Redirect); ok {
			for _, ck := range rd.Cookies {
				http.SetCookie(w, ck)
			}
			w.Header().Set("Location", rd.Location)
			w.WriteHeader(http.StatusFound)
			return
		}
		if st, ok := res.(Stream); ok {
			st.send(w, func() bool { // the session, the user and their role as they are now
				if rt.Auth == AuthNone {
					return true
				}
				p, err := s.deps.Auth.Authenticate(c.Token)
				return err == nil && (rt.Auth != AuthPermission || !p.MustChange && p.Role.Has(rt.Permission))
			})
			return
		}
		if t, ok := res.(Text); ok {
			w.Header().Set("Content-Type", t.ContentType)
			if t.Filename != "" && safeFilename.MatchString(t.Filename) {
				w.Header().Set("Content-Disposition", `attachment; filename="`+t.Filename+`"`)
			}
			w.WriteHeader(status)
			_, _ = w.Write(t.Body)
			return
		}
		writeJSON(w, status, res)
	}
}

// record writes the audit record of a call. why is the reason of a refusal or failure. Failures and refusals are written within a
// budget (a failed login, one of an authenticated caller); a successful read is written within the budget of reads, or of exports for the
// export of the configuration; every other success always is.
func (s *Server) record(c *Call, rt Route, result, why string) error {
	// before anything is throttled: a lock and a change of users are alarms, whether or not the audit line is written
	switch {
	case (isLoginOp(rt.OperationID) || rt.OperationID == "password.change" || rt.OperationID == "users.sshkeys.add" || rt.OperationID == "users.sshkeys.remove") && result != audit.ResultOK && why == "locked":
		s.authAl.noteLocked(s.deps.Now())
	case result == audit.ResultOK && (rt.OperationID == "users.create" || rt.OperationID == "users.update" || rt.OperationID == "users.delete" || rt.OperationID == "users.reset" || rt.OperationID == "users.sshkeys.add" || rt.OperationID == "users.sshkeys.remove" || rt.OperationID == "console.keys.remove" || rt.OperationID == "tokens.create"):
		// (an API token is a way in that outlives a session: its owner and role are in the alarm; its label and id are in the audit log)
		s.authAl.noteChange(s.deps.Now(), rt.OperationID, c.actor, c.target, c.detail["role"])
	}
	switch {
	case result != audit.ResultOK && isLoginOp(rt.OperationID):
		if !s.admit(&s.logins, c.Source) {
			return nil
		}
	case result != audit.ResultOK:
		if !s.admit(&s.authed, nonEmpty(c.actor, c.Source)) {
			return nil
		}
	case rt.OperationID == "cdrs.export" || rt.OperationID == "trace.call" || rt.OperationID == "console.files.download" || rt.OperationID == "support.download":
		// never left out for a budget: an export has a limit of its own, the calls of a trace are opened at the pace of changes (takeWrite), and neither is shown when it cannot be recorded
	case rt.Method == http.MethodGet && rt.OperationID == "config.export":
		if !s.admit(&s.exports, nonEmpty(c.actor, c.Source)) {
			return nil
		}
	case rt.Method == http.MethodGet:
		if !s.admit(&s.reads, nonEmpty(c.actor, c.Source)) {
			return nil
		}
	}
	d := map[string]string{}
	for k, v := range c.detail {
		d[k] = v
	}
	if why != "" {
		d["reason"] = why
	}
	// "via" and "tid" are named so that the audit log's masking leaves them: they say which credential made the call, and which API token
	if c.P.Kind != "" {
		d["via"] = c.P.Kind
	}
	if c.P.TokenID != "" {
		d["tid"] = c.P.TokenID
	}
	if len(d) == 0 {
		d = nil
	}
	actor := c.actor
	if actor == "" {
		actor = "anonymous"
	}
	_, err := s.deps.Audit.Append(audit.Event{Actor: actor, Role: c.role, Source: c.Source, Action: rt.OperationID, Target: c.target, Result: result, Detail: d})
	if err != nil {
		s.deps.Logf("api: audit failed: %v", err)
	}
	return err
}

// isLoginOp says whether the operation is a way to get a session: a failure of one is counted with the failed logins.
func isLoginOp(id string) bool {
	return id == "login" || id == "sso.ldap.login" || id == "sso.exchange" || id == "sso.oidc.callback"
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func isConfigError(err error) bool {
	_, ok := configError(err)
	return ok
}
