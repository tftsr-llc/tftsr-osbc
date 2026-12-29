// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// Bodies of the configuration routes.

// ConfigResponse is the running configuration.
type ConfigResponse struct {
	Version int           `json:"version"`
	Digest  string        `json:"digest"`
	Config  config.Config `json:"config"`
	// Warnings are what is legal in the configuration but worth a person's eye (docs/CONFIG.md, "Warnings"); they never refuse anything. Always a list.
	Warnings []config.Warning `json:"warnings"`
}

// CandidateResponse is the candidate (Present false when there is none) and the revision an edit must be based on.
type CandidateResponse struct {
	Revision int            `json:"revision"`
	Present  bool           `json:"present"`
	Config   *config.Config `json:"config,omitempty"`
	// Warnings are those of the candidate, an empty list when there is none.
	Warnings []config.Warning `json:"warnings"`
}

// CandidateRequest replaces the candidate; Revision is the one read last (0 for the first edit).
type CandidateRequest struct {
	Revision int           `json:"revision"`
	Config   config.Config `json:"config"`
}

// RevisionResponse is the new revision of the candidate, and what is worth a look in it.
type RevisionResponse struct {
	Revision int              `json:"revision"`
	Warnings []config.Warning `json:"warnings"`
}

// DiffResponse is the candidate against the running configuration, as a unified diff.
type DiffResponse struct {
	Changed bool   `json:"changed"`
	Diff    string `json:"diff"`
	// Revision is the revision of the candidate the diff is of: a commit of this revision commits what the diff showed.
	Revision int `json:"revision"`
	// Warnings are those of that revision, so that they are seen before the commit.
	Warnings []config.Warning `json:"warnings"`
}

// CommitRequest makes the candidate live. ConfirmSeconds (10 to 3600, or 0 for none) goes back by itself unless confirmed in time.
type CommitRequest struct {
	Revision       int `json:"revision"`
	ConfirmSeconds int `json:"confirm_seconds,omitempty"`
	// ConfirmAudio is the phrase that a refusal named (audio_at_risk), typed by the one who commits.
	ConfirmAudio string `json:"confirm_audio,omitempty"`
	// ConfirmRinging is the phrase that a refusal named (ringing_911): the commit is made although it cuts a 911 call that is still ringing.
	ConfirmRinging string `json:"confirm_ringing,omitempty"`
}

// CommitResponse is the version a commit (or a rollback) made, with the warnings of the configuration that runs now.
type CommitResponse struct {
	Version   cfgstore.Version `json:"version"`
	ConfirmBy *time.Time       `json:"confirm_by,omitempty"`
	Warnings  []config.Warning `json:"warnings"`
	// Warning is what the person who committed has to do now: the configuration is live.
	Warning string `json:"warning,omitempty"`
	// Restart is what the restart of the signalling service did to the calls; absent when there was none, or when nothing is known of it.
	Restart *keepcalls.Report `json:"restart,omitempty"`
	// CallsText says the same in words.
	CallsText []string `json:"calls_text,omitempty"`
}

// commitResponse is the answer about a version that runs now.
func (c *Call) commitResponse(v cfgstore.Version, run config.Config, lost bool) CommitResponse {
	r := CommitResponse{Version: v, Warning: commitWarning(c, v), Warnings: c.warningsOf(run), Restart: v.Restart}
	if lost {
		r.CallsText = []string{LostRoleText}
	}
	if v.Restart != nil {
		r.CallsText = append(r.CallsText, v.Restart.Lines()...)
		c.Note("calls_kept", strconv.Itoa(v.Restart.Kept))
		c.Note("calls_lost", strconv.Itoa(v.Restart.Lost))
		c.Note("calls_cut", strconv.Itoa(v.Restart.Cut))
	}
	return r
}

// LostRoleText is for a change in which the other node of the pair took the role.
const LostRoleText = "This node lost the active role during the change. The configuration of the other node wins: it replaces this change here within a minute. Commit the change again on the node that is active now."

// ImpactResponse is what a commit of the candidate, or a rollback, does to the calls. It is for the person who decides: nothing is refused because of it.
type ImpactResponse struct {
	// Restarts says that the signalling service restarts, EndsCalls that calls that are up end or can end.
	Restarts  bool `json:"restarts_signalling"`
	EndsCalls bool `json:"ends_calls"`
	// Calls is how many calls there are; absent when that is not known.
	Calls *keepcalls.Now `json:"calls,omitempty"`
	// Text says it in words, with the number of the calls.
	Text []string `json:"text"`
}

// FenceUncheckedText is for a commit or a rollback that brought another fence while this machine did not say what it is (docs/OPERATIONS.md, "Form a pair", step 7).
const FenceUncheckedText = "It could not be checked that ha.fence does not name this node itself, because this node did not say its system UUID. A fence that names its own node powers that node off when it has to take over. Compare the value with the one the OTHER node shows, and test the power-off in both directions with the heartbeat cables pulled (Operations, Form a pair, step 7)."

func commitWarning(c *Call, v cfgstore.Version) string {
	if !v.FenceUnchecked {
		return ""
	}
	c.Note("fence", "not_checked")
	return FenceUncheckedText
}

// RollbackRequest names the version to go back to.
type RollbackRequest struct {
	Version int `json:"version"`
	// ConfirmAudio is the phrase that a refusal named (audio_at_risk), typed by the one who goes back.
	ConfirmAudio string `json:"confirm_audio,omitempty"`
	// ConfirmRinging is as in CommitRequest.
	ConfirmRinging string `json:"confirm_ringing,omitempty"`
}

// VersionsResponse is the history, newest first, with the commit that waits for its confirmation and the reason the last automatic revert
// failed, if either.
type VersionsResponse struct {
	Versions    []cfgstore.Version `json:"versions"`
	Pending     *cfgstore.Pending  `json:"pending,omitempty"`
	RevertError string             `json:"revert_error,omitempty"`
}

// ImportRequest loads a configuration document (see internal/configdoc) into the candidate, or with DryRun only shows what that would
// change. Revision is the candidate's revision as read last (0 for the first edit) and is not used by a dry run. A document that names only
// some sections replaces those and leaves the others as the stored candidate (or the running configuration, with no candidate) has them;
// the host-bound sections (listen, rtpengine) are left alone unless IncludeHostBound is set.
type ImportRequest struct {
	Revision         int             `json:"revision"`
	Document         json.RawMessage `json:"document"`
	DryRun           bool            `json:"dry_run,omitempty"`
	IncludeHostBound bool            `json:"include_host_bound,omitempty"`
}

// ImportResponse says what an import took, what it left alone, and what it changes against the running configuration. Stored is true when
// the candidate was replaced (Revision is then its new revision); nothing is running until a commit.
type ImportResponse struct {
	Applied  []string `json:"applied"`
	Skipped  []string `json:"skipped"`
	Cleared  []string `json:"cleared"` // applied sections that were not empty and that the document empties
	Changed  bool     `json:"changed"`
	Diff     string   `json:"diff"`
	Stored   bool     `json:"stored"`
	Revision int      `json:"revision,omitempty"`
	// Warnings are those of the configuration the import results in, stored or not.
	Warnings []config.Warning `json:"warnings"`
}

// warningsOf is the warnings of a configuration as an answer gives them: a list, also when it is empty.
func (c *Call) warningsOf(cfg config.Config) []config.Warning {
	return append([]config.Warning{}, safeWarnings(cfg, c.srv.licensedCalls(), c.srv.deps.Logf)...)
}

// warnings is what works them out; a test replaces it.
var warnings = config.Config.Warnings

// safeWarnings gives none, and says so in the log, when they cannot be worked out. They are a word to the reader: a fault in them must not lose the answer or
// the audit record of a commit that has already happened.
func safeWarnings(cfg config.Config, licensed int, logf func(string, ...any)) (out []config.Warning) {
	defer func() {
		if r := recover(); r != nil {
			logf("api: the warnings of a configuration could not be worked out: %v", r)
			out = nil
		}
	}()
	return append(warnings(cfg), cfg.KeptCallsWarning(licensed)...)
}

// RunningWarnings gives the warnings of the running configuration for the status and the overview. The pages that stay open ask for the overview every
// 2 seconds, so they are worked out once for each version.
func RunningWarnings(cs *cfgstore.Store, lic func() LicenseStatus, logf func(string, ...any)) func() []config.Warning {
	var mu sync.Mutex
	var of, with int
	var last []config.Warning
	return func() []config.Warning {
		vs := cs.Versions() // before the configuration: one that changes in between is worked out again at the next question
		c, ok := cs.Running()
		if !ok || len(vs) == 0 {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if licensed := licensedCalls(lic); of != vs[0].N || with != licensed {
			of, with, last = vs[0].N, licensed, safeWarnings(c, licensed, logf)
		}
		return last
	}
}

// licensedCalls is the number of calls of the license: 0 when it is not known, below 0 when it is unlimited.
func licensedCalls(lic func() LicenseStatus) int {
	if lic == nil {
		return 0
	}
	l := lic()
	if l.Unlimited {
		return -1
	}
	return max(l.MaxSessions, 0)
}

func (s *Server) licensedCalls() int { return licensedCalls(s.deps.License) }

// importEnvelope is the room an import request has for its own fields around the document.
const importEnvelope = 4096

const maxMessage = 1500

// cleanMessage makes the text of an error fit an answer: valid text, controls other than a newline or tab replaced, cut at a character.
func cleanMessage(s string, n int) string {
	var b strings.Builder
	for _, c := range strings.ToValidUTF8(s, "?") {
		if c < 0x20 && c != '\n' && c != '\t' || c == 0x7f {
			c = ' '
		}
		if b.Len()+utf8.RuneLen(c) > n {
			break
		}
		b.WriteRune(c)
	}
	return strings.TrimSpace(b.String())
}

// short is the first 12 digits of a digest, as the audit log shows it.
func short(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// ConfigRoutes returns the configuration routes (docs/API.md) working on the store: reading the running configuration and the candidate,
// editing the candidate, the diff, commit with an optional confirmation, rollback and the history. Pass them to New as Deps.Extra.
// takingBack, when given, says that the console of the SBC is taking the commit back that waits ("": it is not): nobody confirms it any more, or it would go back all the same.
func ConfigRoutes(cs *cfgstore.Store, takingBack ...func() string) []Route {
	h := &configHandlers{cs: cs, takingBack: func() string { return "" }}
	if len(takingBack) != 0 {
		h.takingBack = takingBack[0]
	}
	return []Route{
		{Method: http.MethodGet, Path: "/v1/config", OperationID: "config.get", Summary: "The running configuration", Auth: AuthPermission, Permission: auth.PermConfigRead,
			Response: ConfigResponse{}, Handler: h.running},
		{Method: http.MethodGet, Path: "/v1/config/schema", OperationID: "config.schema", Summary: "The shape of the configuration document (fields, kinds, which may be left out), for editors",
			Auth: AuthPermission, Permission: auth.PermConfigRead, Response: config.SchemaNode{}, Handler: func(*Call) (any, error) { return config.Schema(), nil }},
		{Method: http.MethodGet, Path: "/v1/config/candidate", OperationID: "config.candidate.get", Summary: "The candidate configuration and its revision",
			Auth: AuthPermission, Permission: auth.PermConfigRead, Response: CandidateResponse{}, Handler: h.candidate},
		{Method: http.MethodPut, Path: "/v1/config/candidate", OperationID: "config.candidate.set", Summary: "Replace the candidate configuration (it must be valid and based on the current revision)",
			Auth: AuthPermission, Permission: auth.PermConfigEdit, Request: CandidateRequest{}, Response: RevisionResponse{}, Audited: true, Handler: h.setCandidate, CheckBody: checkCandidateKeys},
		{Method: http.MethodDelete, Path: "/v1/config/candidate", OperationID: "config.candidate.discard", Summary: "Discard the candidate configuration (query: revision)",
			Auth: AuthPermission, Permission: auth.PermConfigEdit, Audited: true, Handler: h.discard},
		{Method: http.MethodGet, Path: "/v1/config/diff", OperationID: "config.diff", Summary: "What a commit would change: the candidate against the running configuration",
			Auth: AuthPermission, Permission: auth.PermConfigRead, Response: DiffResponse{}, Handler: h.diff},
		{Method: http.MethodGet, Path: "/v1/config/impact", OperationID: "config.impact", Summary: "What a commit of the candidate, or a rollback (query version=N), does to the calls, and how many there are now",
			Auth: AuthPermission, Permission: auth.PermConfigRead, Response: ImpactResponse{}, Handler: h.impact},
		{Method: http.MethodPost, Path: "/v1/config/commit", OperationID: "config.commit", Summary: "Make the candidate the running configuration (most changes restart the signalling service: see config.impact)",
			Auth: AuthPermission, Permission: auth.PermConfigCommit, Request: CommitRequest{}, Response: CommitResponse{}, Audited: true, LongRunning: true, Handler: h.commit},
		{Method: http.MethodPost, Path: "/v1/config/confirm", OperationID: "config.confirm", Summary: "Keep a commit that waits for its confirmation",
			Auth: AuthPermission, Permission: auth.PermConfigCommit, Audited: true, Handler: h.confirm},
		{Method: http.MethodPost, Path: "/v1/config/rollback", OperationID: "config.rollback", Summary: "Make an earlier version the running configuration again",
			Auth: AuthPermission, Permission: auth.PermConfigCommit, Request: RollbackRequest{}, Response: CommitResponse{}, Audited: true, LongRunning: true, Handler: h.rollback},
		{Method: http.MethodGet, Path: "/v1/config/export", OperationID: "config.export", Summary: "The running configuration (query source=candidate for the candidate) as a versioned document, whole or chosen sections (query sections=trunks,routes)",
			Auth: AuthPermission, Permission: auth.PermConfigRead, Response: configdoc.Document{}, Audited: true, Handler: h.export},
		{Method: http.MethodPost, Path: "/v1/config/import", OperationID: "config.import", Summary: "Load an exported document into the candidate (or with dry_run only show what it would change); a commit makes it live",
			Auth: AuthPermission, Permission: auth.PermConfigEdit, Request: ImportRequest{}, Response: ImportResponse{}, Audited: true, Handler: h.importDoc, CheckBody: config.CheckKeys, MaxBody: configdoc.MaxBytes + importEnvelope},
		{Method: http.MethodGet, Path: "/v1/config/versions", OperationID: "config.versions", Summary: "The history of the running configuration, newest first",
			Auth: AuthPermission, Permission: auth.PermConfigRead, Response: VersionsResponse{}, Handler: h.versions},
	}
}

type configHandlers struct {
	cs         *cfgstore.Store
	takingBack func() string
}

func (h *configHandlers) running(call *Call) (any, error) {
	c, ok := h.cs.Running()
	if !ok {
		return nil, errf(http.StatusNotFound, "no_running_config", "no configuration has been committed yet")
	}
	vs := h.cs.Versions()
	return ConfigResponse{Version: vs[0].N, Digest: cfgstore.Digest(c), Config: c, Warnings: call.warningsOf(c)}, nil
}

func (h *configHandlers) candidate(call *Call) (any, error) {
	c, rev, ok := h.cs.Candidate()
	if !ok {
		return CandidateResponse{Revision: rev, Warnings: []config.Warning{}}, nil
	}
	return CandidateResponse{Revision: rev, Present: true, Config: &c, Warnings: call.warningsOf(c)}, nil
}

func (h *configHandlers) setCandidate(c *Call) (any, error) {
	req := c.Body.(*CandidateRequest)
	c.Target("candidate")
	c.Note("doc", short(cfgstore.Digest(req.Config))) // not "digest": the audit log masks that word (SIP digest credentials)
	rev, err := h.cs.SetCandidate(c.P.Name, req.Revision, req.Config)
	if err != nil {
		return nil, err
	}
	c.Note("revision", strconv.Itoa(rev))
	return RevisionResponse{Revision: rev, Warnings: c.warningsOf(req.Config)}, nil
}

// export gives the running configuration, or the candidate, as a document.
func (h *configHandlers) export(c *Call) (any, error) {
	q := c.R.URL.Query()
	for k, v := range q {
		if (k != "source" && k != "sections") || len(v) != 1 {
			return nil, errf(http.StatusBadRequest, "invalid", "the query takes source=running|candidate and sections=a,b once each")
		}
	}
	source := q.Get("source")
	var cfg config.Config
	switch source {
	case "", "running":
		run, ok := h.cs.Running()
		if !ok {
			return nil, errf(http.StatusNotFound, "no_running_config", "no configuration has been committed yet")
		}
		cfg = run
	case "candidate":
		cand, _, ok := h.cs.Candidate()
		if !ok {
			return nil, errf(http.StatusNotFound, "no_candidate", "there is no candidate configuration")
		}
		cfg = cand
	default:
		return nil, errf(http.StatusBadRequest, "invalid", "source is running or candidate")
	}
	var sections []string
	if _, ok := q["sections"]; ok {
		if q.Get("sections") == "" {
			return nil, errf(http.StatusBadRequest, "invalid", "sections names at least one section")
		}
		sections = strings.Split(q.Get("sections"), ",")
	}
	d, err := configdoc.Build(cfg, sections, c.srv.deps.Now())
	if err != nil {
		return nil, errf(http.StatusBadRequest, "invalid", "%s", cleanMessage(err.Error(), maxMessage))
	}
	if source == "" {
		source = "running"
	}
	c.Target(source)
	c.Note("source", source)
	c.Note("sections", strings.Join(d.Sections, ","))
	return d, nil
}

// importDoc reads a document against the stored candidate (the running configuration when there is none), shows the change and, unless it is
// a dry run, stores the result as the candidate. The store reads the base and writes the result under one lock, so the result is built on
// what it replaces. It never commits.
func (h *configHandlers) importDoc(c *Call) (any, error) {
	req := c.Body.(*ImportRequest)
	c.Target("candidate")
	c.Note("dry_run", strconv.FormatBool(req.DryRun))
	if len(req.Document) == 0 {
		return nil, errf(http.StatusBadRequest, "invalid", "the request needs the document")
	}
	// the document is read and checked on its own before the store's lock is taken; only the merge with the base runs under it
	doc, err := configdoc.Decode(req.Document)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "invalid", "%s", cleanMessage(err.Error(), maxMessage))
	}
	var res configdoc.Result
	out, err := h.cs.Import(c.P.Name, req.Revision, !req.DryRun, func(base config.Config) (config.Config, error) {
		r, err := doc.Merge(base, configdoc.ImportOptions{IncludeHostBound: req.IncludeHostBound})
		if err != nil {
			return config.Config{}, errf(http.StatusBadRequest, "invalid", "%s", cleanMessage(err.Error(), maxMessage))
		}
		if len(r.Applied) == 0 {
			return config.Config{}, errf(http.StatusBadRequest, "invalid", "the document takes nothing: every section it names is host-bound (%s) and is left alone unless include_host_bound is set", strings.Join(r.Skipped, ", "))
		}
		res = r
		return r.Config, nil
	})
	if err != nil {
		return nil, err
	}
	resp := ImportResponse{Applied: nonNil(res.Applied), Skipped: nonNil(res.Skipped), Cleared: nonNil(res.Cleared), Changed: out.Diff != "", Diff: out.Diff, Warnings: c.warningsOf(out.Config)}
	c.Note("doc", short(cfgstore.Digest(out.Config)))
	c.Note("applied", strings.Join(resp.Applied, ","))
	if len(resp.Skipped) > 0 {
		c.Note("skipped", strings.Join(resp.Skipped, ","))
	}
	if len(resp.Cleared) > 0 {
		c.Note("cleared", strings.Join(resp.Cleared, ","))
	}
	c.Note("changed_lines", strconv.Itoa(changedLines(out.Diff)))
	if out.Stored {
		c.Note("revision", strconv.Itoa(out.Revision))
		resp.Stored, resp.Revision = true, out.Revision
	}
	return resp, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (h *configHandlers) discard(c *Call) (any, error) {
	c.Target("candidate")
	rev, err := strconv.Atoi(c.R.URL.Query().Get("revision"))
	if err != nil || rev < 0 {
		return nil, errf(http.StatusBadRequest, "invalid", "the query needs revision=N, the candidate's revision")
	}
	return nil, h.cs.DiscardCandidate(c.P.Name, rev)
}

func (h *configHandlers) diff(c *Call) (any, error) {
	d, rev, cand, err := h.cs.DiffRevision()
	if err != nil {
		return nil, err
	}
	return DiffResponse{Changed: d != "", Diff: d, Revision: rev, Warnings: c.warningsOf(cand)}, nil
}

func (h *configHandlers) impact(c *Call) (any, error) {
	version := 0
	if q := c.R.URL.Query().Get("version"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 1 {
			return nil, errf(http.StatusBadRequest, "invalid", "version is the number of a version")
		}
		version = n
	}
	i, err := h.cs.Impact(version)
	if err != nil {
		return nil, err
	}
	if c.srv.deps.ServicesStale != nil { // as audioAllowed asks
		_, relay := c.srv.deps.ServicesStale()
		LeftOver(&i, relay)
	}
	resp := ImpactResponse{Restarts: i.Signalling, EndsCalls: i.EndsCalls()}
	if c.srv.deps.Signalling != nil {
		if st, err := c.srv.deps.Signalling(); err == nil {
			resp.Calls = st.Calls
		}
	}
	resp.Text = ImpactText(i, resp.Calls)
	return resp, nil
}

// LeftOver adds to what a change does that it restarts the media relay, which an earlier change left on other files.
func LeftOver(i *cfgstore.Impact, relay bool) {
	if relay {
		i.Media, i.Signalling = true, true
	}
}

// ImpactText says in words what a change does to the calls; n is how many there are now (nil: not known).
func ImpactText(i cfgstore.Impact, n *keepcalls.Now) []string {
	if !i.Any() {
		return []string{"No service that carries calls is restarted."}
	}
	out := i.Reasons()
	for k, s := range out {
		out[k] = strings.ToUpper(s[:1]) + s[1:] + "."
	}
	if n == nil {
		return append(out, "How many calls there are now is not known.")
	}
	out = append(out, fmt.Sprintf("Now: %d calls are up, %d are being set up (%d of them emergency calls), as of %s.", n.Up, n.SetUp, n.Urgent, n.Time.UTC().Format("15:04:05Z")))
	if i.Signalling && n.OneWay > 0 {
		out = append(out, fmt.Sprintf("%d of those that are up have a caller on TCP or TLS that may not be told when the other side hangs up after the restart.", n.OneWay))
	}
	return out
}

// changedLines counts the lines a diff adds or removes.
func changedLines(d string) int {
	n := 0
	for _, l := range strings.Split(d, "\n") {
		if strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-") {
			n++
		}
	}
	return n
}

// retentionDays is how long the running configuration keeps the journal, in days.
func (h *configHandlers) retentionDays() int {
	run, _ := h.cs.Running()
	return run.Logging.Retention()
}

// noteRetention records a change of the retention of the journal: lowering it deletes the older entries when journald restarts, and the sealing of the
// journal cannot show that they were deleted. It also says when journald did not take the new value.
func (h *configHandlers) noteRetention(c *Call, before int, journalFailed bool) {
	for k, v := range cfgstore.RetentionDetail(before, h.retentionDays(), journalFailed) {
		c.Note(k, v)
	}
}

// noteVersion records what a commit or a rollback made (nothing, when it made no version).
func (h *configHandlers) noteVersion(c *Call, retention int, v cfgstore.Version) {
	if v.N == 0 {
		return
	}
	h.noteRetention(c, retention, v.JournalRestartFailed)
	c.Note("version", strconv.Itoa(v.N))
	c.Note("after", short(v.Digest))
	if v.HAPathsUnchecked {
		c.Note("ha_paths", "unchecked")
	}
}

func (h *configHandlers) commit(c *Call) (any, error) {
	req := c.Body.(*CommitRequest)
	c.Target("running")
	before := "none"
	if run, ok := h.cs.Running(); ok {
		before = short(cfgstore.Digest(run))
	}
	if d, err := h.cs.Diff(); err == nil {
		c.Note("changed_lines", strconv.Itoa(changedLines(d)))
	}
	c.Note("before", before)
	if req.ConfirmSeconds < 0 || req.ConfirmSeconds > int(cfgstore.MaxConfirm/time.Second) {
		return nil, errf(http.StatusBadRequest, "invalid", "confirm_seconds is 0 or %d to %d", int(cfgstore.MinConfirm/time.Second), int(cfgstore.MaxConfirm/time.Second))
	}
	if req.ConfirmSeconds > 0 {
		c.Note("confirm_seconds", strconv.Itoa(req.ConfirmSeconds))
	}
	if cand, rev, ok := h.cs.Candidate(); ok && rev == req.Revision { // any other revision is refused by the commit
		// asked here alone: a rollback, the console's network commands and replication go to the store and are never refused for it
		if who := cand.MediaUnstated(); len(who) > 0 {
			return nil, errf(http.StatusUnprocessableEntity, "media_not_stated", "set media_from_sip_addresses (audio from the SIP addresses) or list media_networks (a missing address is no audio), for: %s", unstatedNames(who))
		}
		if anyone := cand.MediaAnyone(); len(anyone) > 0 {
			return nil, errf(http.StatusUnprocessableEntity, "media_open_to_anyone", "list the media networks in security.media_networks, or narrow the sources: security.media_from_sip_addresses would open the media ports to every address (%s)", firstNames(anyone, 1))
		}
		if err := h.audioAllowed(c, cand, req.ConfirmAudio); err != nil {
			return nil, err
		}
	}
	retention := h.retentionDays()
	v, err := h.cs.Commit(c.P.Name, req.Revision, time.Duration(req.ConfirmSeconds)*time.Second, personsOptions(c, req.ConfirmRinging)...)
	h.noteVersion(c, retention, v)
	if err != nil {
		if v.N != 0 { // live, but the state could not be written
			return nil, errf(http.StatusInternalServerError, "state_not_saved", "%s", cleanMessage(err.Error(), maxMessage))
		}
		return nil, err
	}
	run, _ := h.cs.Running()
	resp := c.commitResponse(v, run, h.cs.LostRole())
	if p, ok := h.cs.Pending(); ok {
		resp.ConfirmBy = &p.Deadline
	}
	return resp, nil
}

// The refusals of a commit are cut at 300 characters by the web interface: what to do stands first, and only some of the names follow.
func firstNames(names []string, most int) string {
	if len(names) <= most {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s, and %d more", strings.Join(names[:most], ", "), len(names)-most)
}

// unstatedNames are those of config.MediaUnstated: trunks, and "security" for the callers that are no trunk, which is always said.
func unstatedNames(who []string) string {
	trunks := slices.DeleteFunc(slices.Clone(who), func(n string) bool { return n == "security" })
	out := []string{}
	if len(trunks) > 0 {
		out = append(out, firstNames(trunks, 2))
	}
	if len(trunks) < len(who) {
		out = append(out, "the callers that are no trunk (under security)")
	}
	return strings.Join(out, ", and ")
}

// audioAllowed refuses a change that would cut live audio, until the person who makes it types the phrase (docs/HA-REPLICATION.md, "Actions that would cut audio").
// The hand-over that other changes of the HA settings need is held by the HA service itself.
func (h *configHandlers) audioAllowed(c *Call, to config.Config, said string) error {
	run, ok := h.cs.Running()
	if !ok || c.srv.deps.AudioAtRisk == nil {
		return nil
	}
	left := false // the relay was left on other files by an earlier change, and this one restarts it
	if c.srv.deps.ServicesStale != nil {
		_, relay := c.srv.deps.ServicesStale()
		left = relay && render.LocalRelay(to)
	}
	restarts := left || h.cutsAudio(run, to)
	if !restarts && !render.NarrowsMedia(run, to) {
		return nil
	}
	loss := c.srv.deps.AudioAtRisk()
	if loss.None() {
		return nil
	}
	noteAudio(c, loss)
	if !loss.Confirmed(said) {
		why := "this change restarts the media relay, or changes the addresses of a heartbeat path (the pair is then on one path until the calls end)"
		if left {
			why = "the media relay does not run the installed files (alarm config.services.stale), and this change restarts it"
		}
		if !restarts {
			why = "this change narrows where the media ports take audio from (media_networks, media_from_sip_addresses, proxy sets), for the calls that are up too: any of them whose audio comes from elsewhere loses it"
		}
		return errf(http.StatusConflict, "audio_at_risk", "%s: %s", why, loss.Refusal())
	}
	if ha.IsAudioPhrase(said) {
		c.Note("confirmed", said)
	}
	return nil
}

// cutsAudio says whether a change from one configuration to the other costs audio: it restarts the relay, or changes the addresses of a heartbeat path of a pair, for
// which the role is handed over, and the standby cannot hold the media of the calls while it is on other addresses than this node.
func (h *configHandlers) cutsAudio(from, to config.Config) bool {
	return render.RelayRestarts(from, to) || from.HA != nil && to.HA != nil && (from.HA.Link != to.HA.Link || from.HA.Second != to.HA.Second)
}

// personsOptions are those of a commit or a rollback that a person asks for here, after audioAllowed: it restarts what an earlier one left on other files.
func personsOptions(c *Call, said string) []cfgstore.Option {
	return append(ringingAllowed(c, said), cfgstore.RestartLeftOver())
}

// ringingAllowed is what a person's phrase allows a commit or a rollback to do to a 911 call that is still ringing: cut it, with the phrase of the refusal and
// nothing else. What was typed goes into the record only when it is that phrase.
func ringingAllowed(c *Call, said string) []cfgstore.Option {
	if said != keepcalls.CutRingingPhrase {
		return nil
	}
	c.Note("confirmed_911", said)
	return []cfgstore.Option{cfgstore.CutRinging()}
}

// noteAudio puts what an action costs in audio into its record.
func noteAudio(c *Call, l ha.AudioLoss) {
	n := func(v int) string {
		if v < 0 {
			return "unknown"
		}
		return strconv.Itoa(v)
	}
	c.Note("audio_calls", n(l.Calls))
	c.Note("audio_emergency_calls", n(l.Emergency))
}

func (h *configHandlers) confirm(c *Call) (any, error) {
	c.Target("running")
	if why := h.takingBack(); why != "" {
		return nil, errf(http.StatusConflict, "console_change_waits", "nothing was confirmed: %s", why)
	}
	return nil, h.cs.Confirm(c.P.Name)
}

func (h *configHandlers) rollback(c *Call) (any, error) {
	req := c.Body.(*RollbackRequest)
	c.Target("running")
	c.Note("to", strconv.Itoa(req.Version))
	if to, err := h.cs.VersionConfig(req.Version); err == nil { // a version that cannot be read is refused by the rollback
		if err := h.audioAllowed(c, to, req.ConfirmAudio); err != nil {
			return nil, err
		}
	}
	retention := h.retentionDays()
	v, err := h.cs.Rollback(c.P.Name, req.Version, personsOptions(c, req.ConfirmRinging)...)
	h.noteVersion(c, retention, v)
	if err != nil {
		if v.N != 0 {
			return nil, errf(http.StatusInternalServerError, "state_not_saved", "%s", cleanMessage(err.Error(), maxMessage))
		}
		return nil, err
	}
	run, _ := h.cs.Running()
	return c.commitResponse(v, run, h.cs.LostRole()), nil
}

func (h *configHandlers) versions(*Call) (any, error) {
	out := VersionsResponse{Versions: h.cs.Versions()}
	if p, ok := h.cs.Pending(); ok {
		out.Pending = &p
	}
	if why, waits := h.cs.RevertWaiting(); waits {
		out.RevertError = why
	} else if err := h.cs.RevertError(); err != nil {
		// the command output and paths of the failure are in the audit record (audit.read), not for everyone who can read the history
		out.RevertError = "the last automatic revert failed or was given up: see the audit log (config.revert.failed, config.revert.abandoned)"
	}
	return out, nil
}

// configError maps the configuration store's errors to answers; ok is false for an error that is not one of its own.
func configError(err error) (*Error, bool) {
	trim := func(sentinel error) string {
		return cleanMessage(strings.TrimPrefix(err.Error(), sentinel.Error()+": "), maxMessage)
	}
	switch {
	case errors.Is(err, render.ErrNotLicensed):
		return errf(http.StatusPaymentRequired, "not_licensed", "%s", cleanMessage(err.Error(), maxMessage)), true
	case errors.Is(err, render.ErrNotImplemented):
		return errf(http.StatusNotImplemented, "not_implemented", "%s", cleanMessage(err.Error(), maxMessage)), true
	case errors.As(err, new(*keepcalls.RingingError)):
		var ringing *keepcalls.RingingError
		errors.As(err, &ringing)
		return errf(http.StatusConflict, "ringing_911", "%s", ringing.Error()), true
	case errors.Is(err, cfgstore.ErrApply):
		return errf(http.StatusUnprocessableEntity, "apply_failed", "%s", trim(cfgstore.ErrApply)), true
	case errors.Is(err, cfgstore.ErrInvalid):
		return errf(http.StatusBadRequest, "invalid", "%s", trim(cfgstore.ErrInvalid)), true
	case errors.Is(err, cfgstore.ErrConflict):
		return errf(http.StatusConflict, "conflict", "the candidate was changed since you read it: read it again"), true
	case errors.Is(err, cfgstore.ErrNoCandidate):
		return errf(http.StatusNotFound, "no_candidate", "there is no candidate configuration"), true
	case errors.Is(err, cfgstore.ErrPending):
		return errf(http.StatusConflict, "pending", "a commit is waiting for its confirmation: confirm it or wait for it to revert"), true
	case errors.Is(err, cfgstore.ErrBusy):
		return errf(http.StatusConflict, "busy", "a configuration change is being applied: look at the history in a moment"), true
	case errors.Is(err, cfgstore.ErrStandby):
		return errf(http.StatusConflict, "standby", "this node is the standby of a pair: change the shared part of the configuration (trunks, routes, TLS, listen, relay, virtual addresses, HA policy) on the active node"), true
	case errors.Is(err, cfgstore.ErrFrozen):
		return errf(http.StatusConflict, "frozen", "the configuration is frozen while the SBC is upgraded, until both nodes of a pair run the same release: finish the upgrade; an administrator can lift the freeze for an urgent change"), true
	case errors.Is(err, cfgstore.ErrNoPending):
		return errf(http.StatusConflict, "no_pending", "no commit is waiting for confirmation"), true
	case errors.Is(err, cfgstore.ErrNotFound):
		return errf(http.StatusNotFound, "no_such_version", "no such version (the history keeps the last %d)", cfgstore.MaxVersions), true
	}
	return nil, false
}

// checkCandidateKeys refuses a candidate whose configuration has a key twice (encoding/json would keep the last and match names without
// regard to case, so `Allowed_Sources` after `allowed_sources` would silently replace it): the same rule config.Parse applies.
func checkCandidateKeys(raw []byte) error {
	var env struct {
		Config json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || len(env.Config) == 0 {
		return nil //nolint:nilerr // the decoder that follows reports the shape problems
	}
	return config.CheckKeys(env.Config)
}

// AuditConfigEvents makes what happens to the configuration without a request (a commit that was not confirmed and was reverted, a
// revert that failed or was given up, a change an earlier run did not finish) a record in the audit log.
func AuditConfigEvents(cs *cfgstore.Store, log *audit.Log, logf func(string, ...any)) {
	cs.SetNotify(func(e cfgstore.Event) {
		result := configEventResult(e.Kind)
		if _, err := log.Append(audit.Event{Actor: "system", Action: "config." + e.Kind, Target: "config", Result: result, Detail: e.Detail}); err != nil {
			logf("api: audit failed: %v", err)
		}
	})
}

// configEventResult is the result an audit record of a configuration event carries: a failure of any kind is an error.
func configEventResult(kind string) string {
	switch kind {
	case "revert.waits", "revert.failed", "revert.abandoned", "reapply.failed", "replica.failed", "replica.uncertain":
		return audit.ResultError
	}
	return audit.ResultOK
}
