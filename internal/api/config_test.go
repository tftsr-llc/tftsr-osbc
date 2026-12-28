// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

type recordingApplier struct {
	mu      sync.Mutex
	applied []config.Config
	err     error
}

func (r *recordingApplier) Apply(c config.Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.applied = append(r.applied, c)
	return nil
}

func (r *recordingApplier) n() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.applied)
}

func testCfg(port int) config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: 5060, TCPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1"}},
		Trunks:    []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: port, Transport: "udp", MediaFromSIP: true}},
		Routes:    []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}},
	}
}

// newConfigHarness is the harness with a configuration store behind the config routes.
func newConfigHarness(t *testing.T) (*harness, *cfgstore.Store, *recordingApplier) {
	t.Helper()
	ra := &recordingApplier{}
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), ra)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	h := newHarness(t, ConfigRoutes(cs)...)
	cs.SetClock(h.clk.now)
	return h, cs, ra
}

// The console rolls back what it is taking back, whatever the web interface says of it meanwhile.
func TestAChangeThatTheConsoleTakesBackIsNotConfirmed(t *testing.T) {
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), &recordingApplier{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	why := "a change of the console is being taken back"
	h := newHarness(t, ConfigRoutes(cs, func() string { return why })...)
	cs.SetClock(h.clk.now)
	admin, op := h.login("alice"), h.login("oscar")
	h.putCandidate(op, 0, 5060)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	h.putCandidate(op, 1, 5061)
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2, ConfirmSeconds: 60}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/config/confirm", admin, nil); r.status != 409 || r.errCode(t) != "console_change_waits" || !strings.Contains(string(r.body), why) {
		t.Errorf("%d %s", r.status, r.body)
	}
	if _, waits := cs.Pending(); !waits {
		t.Error("it was confirmed")
	}
	why = ""
	if r := h.do("POST", "/v1/config/confirm", admin, nil); r.status != 204 {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func (h *harness) putCandidate(tok string, rev, port int) resp {
	return h.do("PUT", "/v1/config/candidate", tok, CandidateRequest{Revision: rev, Config: testCfg(port)})
}

func TestTheConfigurationRoutesFollowTheRoles(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	viewer, op, admin := h.login("vera"), h.login("oscar"), h.login("alice")
	if r := h.do("GET", "/v1/config/candidate", viewer, nil); r.status != 200 || r.json(t)["present"] != false {
		t.Errorf("a viewer reads the candidate: %d %s", r.status, r.body)
	}
	if r := h.putCandidate(viewer, 0, 5060); r.status != 403 {
		t.Errorf("a viewer edits: %d", r.status)
	}
	if r := h.putCandidate(op, 0, 5060); r.status != 200 || r.json(t)["revision"] != float64(1) {
		t.Fatalf("an operator edits: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/config/commit", op, CommitRequest{Revision: 1}); r.status != 403 {
		t.Errorf("an operator commits: %d", r.status)
	}
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1}); r.status != 200 {
		t.Errorf("an administrator commits: %d %s", r.status, r.body)
	}
}

func TestEditingDiffingCommittingAndReadingTheRunningConfiguration(t *testing.T) {
	h, _, ra := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	if r := h.do("GET", "/v1/config", op, nil); r.status != 404 || r.errCode(t) != "no_running_config" {
		t.Errorf("before any commit: %d %s", r.status, r.body)
	}
	if r := h.do("GET", "/v1/config/diff", op, nil); r.status != 404 || r.errCode(t) != "no_candidate" {
		t.Errorf("a diff without a candidate: %d %s", r.status, r.body)
	}
	bad := testCfg(5060)
	bad.Routes[0].Trunk = "nobody"
	if r := h.do("PUT", "/v1/config/candidate", op, CandidateRequest{Revision: 0, Config: bad}); r.status != 400 || !strings.Contains(r.json(t)["error"].(map[string]any)["message"].(string), "nobody") {
		t.Errorf("an invalid candidate: %d %s", r.status, r.body)
	}
	if r := h.putCandidate(op, 0, 5060); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.putCandidate(op, 0, 5061); r.status != 409 || r.errCode(t) != "conflict" {
		t.Errorf("an edit on a stale revision: %d %s", r.status, r.body)
	}
	d := h.do("GET", "/v1/config/diff", op, nil)
	if d.status != 200 || d.json(t)["changed"] != true || !strings.Contains(d.json(t)["diff"].(string), `+      "port": 5060`) {
		t.Errorf("%d %s", d.status, d.body)
	}
	if d.json(t)["revision"] != float64(1) {
		t.Errorf("the diff does not say which revision of the candidate it is of: %s", d.body)
	}
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2}); r.status != 409 {
		t.Errorf("a commit of another revision: %d", r.status)
	}
	c := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	if c.status != 200 || c.json(t)["version"].(map[string]any)["n"] != float64(1) || ra.n() != 1 {
		t.Fatalf("%d %s", c.status, c.body)
	}
	run := h.do("GET", "/v1/config", op, nil)
	if run.status != 200 || run.json(t)["version"] != float64(1) || len(run.json(t)["digest"].(string)) != 64 ||
		run.json(t)["config"].(map[string]any)["trunks"].([]any)[0].(map[string]any)["port"] != float64(5060) {
		t.Errorf("%d %s", run.status, run.body)
	}
	if r := h.do("GET", "/v1/config/candidate", op, nil); r.json(t)["present"] != false || r.json(t)["revision"] != float64(1) {
		t.Errorf("the candidate after its commit: %s", r.body)
	}
	if r := h.do("DELETE", "/v1/config/candidate?revision=1", op, nil); r.status != 404 {
		t.Errorf("discarding nothing: %d", r.status)
	}
	h.putCandidate(op, 1, 5099)
	if r := h.do("DELETE", "/v1/config/candidate?revision=1", op, nil); r.status != 409 {
		t.Errorf("a discard on a stale revision: %d", r.status)
	}
	if r := h.do("DELETE", "/v1/config/candidate?revision=2", op, nil); r.status != 204 {
		t.Errorf("a discard: %d", r.status)
	}
	if r := h.do("DELETE", "/v1/config/candidate?revision=x", op, nil); r.status != 400 {
		t.Errorf("a bad revision: %d", r.status)
	}
}

func TestAConfigurationThatCannotBeMadeLiveIsRefusedAndTheCandidateStays(t *testing.T) {
	h, cs, ra := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.putCandidate(op, 0, 5060)
	ra.err = errors.New("the kamailio check refused the configuration: syntax error at line 3")
	r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	if r.status != 422 || r.errCode(t) != "apply_failed" || !strings.Contains(r.body2(), "syntax error at line 3") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if _, _, ok := cs.Candidate(); !ok {
		t.Error("the candidate was lost with the failed commit")
	}
	last := h.records(1)[0]
	if last.Action != "config.commit" || last.Result != audit.ResultError {
		t.Errorf("a failed commit is not in the audit log: %+v", last)
	}
	ra.err = nil
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1}); r.status != 200 {
		t.Errorf("after the cause was removed: %d %s", r.status, r.body)
	}
}

func (r resp) body2() string { return string(r.body) }

func TestAConfigurationThatNeedsALicenseIsAnError402(t *testing.T) {
	h, _, ra := newConfigHarness(t)
	ra.err = render.ErrNotLicensed
	op, admin := h.login("oscar"), h.login("alice")
	h.putCandidate(op, 0, 5060)
	r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	if r.status != 402 || r.errCode(t) != "not_licensed" {
		t.Errorf("%d %s", r.status, r.body)
	}
	_ = license.Free
}

func TestACommitConfirmRevertsUnlessConfirmed(t *testing.T) {
	h, cs, ra := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.putCandidate(op, 0, 5060)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	h.putCandidate(op, 1, 5099)
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2, ConfirmSeconds: 3}); r.status != 400 {
		t.Errorf("a confirm time under the minimum: %d", r.status)
	}
	r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2, ConfirmSeconds: 60})
	if r.status != 200 || r.json(t)["confirm_by"] == nil {
		t.Fatalf("%d %s", r.status, r.body)
	}
	v := h.do("GET", "/v1/config/versions", op, nil)
	if v.json(t)["pending"] == nil || len(v.json(t)["versions"].([]any)) != 2 {
		t.Errorf("%s", v.body)
	}
	h.putCandidate(op, 2, 5111)
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 3}); r.status != 409 || r.errCode(t) != "pending" {
		t.Errorf("a commit while one waits: %d %s", r.status, r.body)
	}
	h.clk.advance(2 * time.Minute)
	if !cs.Tick() {
		t.Fatal("no revert")
	}
	if run, _ := cs.Running(); run.Trunks[0].Port != 5060 || ra.n() != 3 {
		t.Errorf("running %d after %d applies", run.Trunks[0].Port, ra.n())
	}
	// confirming
	h.putCandidate(op, 3, 5120)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 4, ConfirmSeconds: 60})
	if r := h.do("POST", "/v1/config/confirm", admin, nil); r.status != 204 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/config/confirm", admin, nil); r.status != 409 || r.errCode(t) != "no_pending" {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestRollbackReturnsToAnEarlierVersion(t *testing.T) {
	h, cs, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.putCandidate(op, 0, 5060)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	h.putCandidate(op, 1, 5070)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2})
	if r := h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: 99}); r.status != 404 || r.errCode(t) != "no_such_version" {
		t.Errorf("%d %s", r.status, r.body)
	}
	r := h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: 1})
	if r.status != 200 || r.json(t)["version"].(map[string]any)["n"] != float64(3) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if run, _ := cs.Running(); run.Trunks[0].Port != 5060 {
		t.Errorf("%d", run.Trunks[0].Port)
	}
	rec := h.records(1)[0]
	if rec.Action != "config.rollback" || rec.Detail["to"] != "1" || rec.Result != audit.ResultOK {
		t.Errorf("%+v", rec)
	}
}

func TestTheAuditRecordsOfConfigurationChangesNameWhatChanged(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.putCandidate(op, 0, 5060)
	edit := h.records(1)[0]
	if edit.Action != "config.candidate.set" || edit.Target != "candidate" || len(edit.Detail["doc"]) != 12 || edit.Detail["revision"] != "1" || edit.Actor != "oscar" {
		t.Errorf("%+v", edit)
	}
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	com := h.records(1)[0]
	if com.Action != "config.commit" || com.Detail["version"] != "1" || len(com.Detail["after"]) != 12 || com.Detail["before"] != "none" || com.Actor != "alice" {
		t.Errorf("%+v", com)
	}
	h.putCandidate(op, 1, 5099)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2})
	com = h.records(1)[0]
	if com.Detail["before"] == "none" || com.Detail["before"] == com.Detail["after"] || com.Detail["changed_lines"] != "2" {
		t.Errorf("%+v", com)
	}
}

func TestACandidateWithUnknownFieldsOrTheWrongShapeIsRefused(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op := h.login("oscar")
	for name, body := range map[string]string{
		"an unknown field":        `{"revision":0,"config":{"listen":{"address":"192.0.2.10","udp_port":5060},"surprise":1}}`,
		"an unknown nested field": `{"revision":0,"config":{"listen":{"address":"192.0.2.10","udp_port":5060,"bogus":true}}}`,
		"no config":               `{"revision":0}`,
		"a string for a number":   `{"revision":"0","config":{}}`,
		"a key given twice":       `{"revision":0,"config":{"listen":{"address":"192.0.2.10","udp_port":5060},"security":{"allowed_sources":["10.0.0.0/8"],"Allowed_Sources":[]}}}`,
	} {
		if r := h.do("PUT", "/v1/config/candidate", op, body); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
}

func TestTheOpenAPIDocumentDescribesTheConfigurationBodies(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	doc := h.do("GET", "/v1/openapi.json", "", nil).json(t)
	comps := doc["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"CandidateRequest", "Config", "CommitRequest", "RollbackRequest", "Version", "Trunk", "Listen"} {
		if _, ok := comps[name]; !ok {
			t.Errorf("no schema %s", name)
		}
	}
	if comps["Trunk"].(map[string]any)["additionalProperties"] != false {
		t.Error("the trunk schema accepts unknown properties, the decoder does not")
	}
}

func TestAConfirmationDuringAnApplyIsAnAnswerNotAFalseSuccess(t *testing.T) {
	if got, ok := configError(cfgstore.ErrBusy); !ok || got.Status != 409 || got.Code != "busy" {
		t.Errorf("%+v %v", got, ok)
	}
}

func TestReadersSeeThatARevertFailedButNotTheCommandOutput(t *testing.T) {
	h, cs, ra := newConfigHarness(t)
	op, admin, viewer := h.login("oscar"), h.login("alice"), h.login("vera")
	h.putCandidate(op, 0, 5060)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	h.putCandidate(op, 1, 5099)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2, ConfirmSeconds: 30})
	ra.mu.Lock()
	ra.err = errors.New("systemctl: exit status 1: Job failed, see /var/log/secret-path/kamailio.log")
	ra.mu.Unlock()
	h.clk.advance(time.Minute)
	cs.Tick()
	r := h.do("GET", "/v1/config/versions", viewer, nil)
	got, _ := r.json(t)["revert_error"].(string)
	if got == "" || strings.Contains(got, "secret-path") || strings.Contains(got, "systemctl") {
		t.Errorf("revert_error for a reader: %q", got)
	}
}

func TestWhatHappensWithoutARequestIsAnAuditRecord(t *testing.T) {
	h, cs, ra := newConfigHarness(t)
	AuditConfigEvents(cs, h.log, func(string, ...any) {})
	op, admin := h.login("oscar"), h.login("alice")
	h.putCandidate(op, 0, 5060)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	h.putCandidate(op, 1, 5099)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2, ConfirmSeconds: 30})
	ra.mu.Lock()
	ra.err = errors.New("restart failed")
	ra.mu.Unlock()
	h.clk.advance(time.Minute)
	cs.Tick()
	var found bool
	for _, rec := range h.records(200) {
		if rec.Action == "config.revert.failed" && rec.Actor == "system" && rec.Result == audit.ResultError && rec.Detail["reason"] != "" {
			found = true
		}
	}
	if !found {
		t.Error("no audit record of the failed revert")
	}
}

var _ = auth.RoleAdmin

func TestTheRoutesThatApplyAConfigurationHaveALongerWriteDeadline(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	long := map[string]bool{}
	for _, rt := range h.srv.Routes() {
		if rt.LongRunning {
			long[rt.OperationID] = true
		}
	}
	// and the four that wait for the maintenance helper (applyspool.MaintTimeout, minutes), and the two that ask the standby's
	if len(long) != 9 || !long["media.sessions.release"] || !long["calls.end"] || !long["maintenance.peer.quiesce"] || !long["maintenance.peer.cancel"] || !long["config.commit"] || !long["config.rollback"] || !long["maintenance.quiesce"] || !long["maintenance.cancel"] || !long["maintenance.force"] {
		t.Errorf("%v", long)
	}
}

func TestTheStatusSaysWhenTheAuditLogCannotRotate(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	vera := h.login("vera")
	if got := h.do("GET", "/v1/status", vera, nil).json(t); got["audit_rotation_failing"] != nil {
		t.Errorf("a healthy log: %v", got)
	}
	// a file already has the name the first segment would get, so the log cannot rotate
	if err := os.WriteFile(filepath.Join(h.dir, "audit-00000000000000000001.log"), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.log.SetSegmentLimit(audit.MinSegmentBytes); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ { // the records of these logins fill the file past its limit
		h.login("oscar")
	}
	if h.log.RotateError() == nil {
		t.Fatal("the rotation did not fail")
	}
	if got := h.do("GET", "/v1/status", vera, nil).json(t); got["audit_rotation_failing"] != true {
		t.Errorf("the status does not say that the log cannot rotate: %v", got)
	}
}

func TestAnAuditVerifyFailureDoesNotShowThePathsOfTheServer(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	ada := h.login("ada")
	// a file that is not a segment's but is named like one: the verification fails with an error that names a path
	if err := os.Symlink("/etc/hostname", filepath.Join(h.dir, "audit-00000000000000000009.log")); err != nil {
		t.Fatal(err)
	}
	r := h.do("GET", "/v1/audit/verify", ada, nil)
	if r.status != 200 || r.json(t)["ok"] != false {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if strings.Contains(string(r.body), h.dir) {
		t.Errorf("the answer names the server's audit directory: %s", r.body)
	}
}

func TestTheStatusShowsTheAuditForwardingWhenItIsConfigured(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	vera := h.login("vera")
	if got := h.do("GET", "/v1/status", vera, nil).json(t); got["audit_forward"] != nil {
		t.Errorf("forwarding is not configured: %v", got)
	}
	h.srv.deps.AuditForward = func() ForwardStatus {
		return ForwardStatus{Acked: 40, Head: 42, Connected: true, Error: "connecting to the collector: dial tcp 192.0.2.9:6514: connect: connection refused"}
	}
	got := h.do("GET", "/v1/status", vera, nil).json(t)["audit_forward"].(map[string]any)
	if got["acked"] != float64(40) || got["head"] != float64(42) || got["connected"] != true || got["failing"] != true {
		t.Errorf("%v", got)
	}
	if _, leaked := got["error"]; leaked {
		t.Error("the text of a network error goes to readers of the status")
	}
}

func TestTheStatusShowsTheLicenseStateWhenItIsKnown(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	vera := h.login("vera")
	if got := h.do("GET", "/v1/status", vera, nil).json(t); got["license"] != nil {
		t.Errorf("no license source is configured: %v", got)
	}
	exp := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "grace", Edition: "enterprise", MaxSessions: 300, Expires: exp, GraceEnds: exp.Add(90 * 24 * time.Hour)}
	}
	got := h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)
	if got["state"] != "grace" || got["edition"] != "enterprise" || got["max_sessions"] != float64(300) || got["expires"] == nil || got["grace_ends"] == nil {
		t.Errorf("%v", got)
	}
	if got["notice"] == nil || !strings.Contains(got["notice"].(string), "not operating under a valid license") {
		t.Errorf("an expired license is said loudly in the status: %v", got)
	}
	h.srv.deps.License = func() LicenseStatus { return LicenseStatus{State: "active", Edition: "enterprise", MaxSessions: 300} }
	if got := h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any); got["notice"] != nil {
		t.Errorf("an active license has no notice: %v", got)
	}
	// a perpetual license of the psap edition: unlimited, and what the other v2 states say
	until := time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC)
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "build_grace", Edition: "psap", Unlimited: true, GraceEnds: exp, UpdatesUntil: until}
	}
	got = h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)
	if got["unlimited"] != true || got["max_sessions"] != float64(0) || got["updates_until"] == nil || got["grace_ends"] == nil {
		t.Errorf("%v", got)
	}
	if n, _ := got["notice"].(string); !strings.Contains(n, "outside") || !strings.Contains(n, "license covers") {
		t.Errorf("a build outside the license's period is said loudly: %v", got)
	}
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "build_not_covered", Edition: "community", MaxSessions: 5, UpdatesUntil: until}
	}
	got = h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)
	if n, _ := got["notice"].(string); !strings.Contains(n, "not covered") || !strings.Contains(n, "2027-05-01") || strings.Contains(n, "expired") {
		t.Errorf("a build that is not covered is not an expired license, and the notice names the date: %v", got)
	}
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "support_ended", Edition: "psap", Unlimited: true, UpdatesUntil: until}
	}
	got = h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)
	if n, _ := got["notice"].(string); !strings.Contains(n, "support") || !strings.Contains(n, "keeps working") {
		t.Errorf("the end of support is said, with the reassurance that nothing stops: %v", got)
	}
}

func TestEveryFailureOfAConfigurationEventIsAnErrorRecord(t *testing.T) {
	for _, k := range []string{"revert.failed", "revert.abandoned", "reapply.failed", "replica.failed", "replica.uncertain"} {
		if configEventResult(k) != audit.ResultError {
			t.Errorf("%s", k)
		}
	}
	for _, k := range []string{"revert", "reapply", "replica.applied", "commit.interrupted"} {
		if configEventResult(k) != audit.ResultOK {
			t.Errorf("%s", k)
		}
	}
}

// Lowering the retention of the journal deletes older entries when journald restarts, and sealing cannot show it: the audit record of a commit or
// a rollback that changes it says from what to what.
func TestTheAuditRecordNamesAChangeOfTheLogRetention(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	put := func(rev int, days int) {
		c := testCfg(5060)
		if days > 0 {
			c.Logging = &config.Logging{RetentionDays: days}
		}
		if r := h.do("PUT", "/v1/config/candidate", op, CandidateRequest{Revision: rev, Config: c}); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	put(0, 0)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	if _, ok := h.records(1)[0].Detail["retention_days_before"]; ok {
		t.Errorf("a commit that leaves the retention alone names it: %+v", h.records(1)[0])
	}
	put(1, 90)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2})
	if d := h.records(1)[0].Detail; d["retention_days_before"] != "30" || d["retention_days_after"] != "90" || d["retention_lowered"] != "" {
		t.Errorf("raised: %+v", d)
	}
	put(2, 7)
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 3})
	if d := h.records(1)[0].Detail; d["retention_days_before"] != "90" || d["retention_days_after"] != "7" || d["retention_lowered"] != "true" {
		t.Errorf("lowered: %+v", d)
	}
	h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: 2})
	rec := h.records(1)[0]
	if rec.Action != "config.rollback" || rec.Detail["retention_days_before"] != "7" || rec.Detail["retention_days_after"] != "90" || rec.Detail["retention_lowered"] != "" {
		t.Errorf("a rollback: %+v", rec)
	}
}

func TestTheSchemaOfTheConfigurationIsServedToThoseWhoMayReadIt(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	viewer := h.login("vera")
	r := h.do("GET", "/v1/config/schema", viewer, nil)
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	var s struct {
		Kind   string `json:"kind"`
		Fields []struct {
			Name string `json:"name"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(r.body, &s); err != nil || s.Kind != "object" || len(s.Fields) < 10 {
		t.Errorf("%v %s", err, r.body)
	}
	if r := h.do("GET", "/v1/config/schema", "", nil); r.status != 401 {
		t.Errorf("without a token: %d", r.status)
	}
}

// A standby of a pair refuses a change of the shared part of the configuration; the answer says so, so that the operator goes to the active node (it was a
// bare 500 "the request failed").
func TestAStandbyRefusingASharedChangeIsAnAnswerNotAnInternalError(t *testing.T) {
	got, ok := configError(fmt.Errorf("%w; change the shared part on the active node", cfgstore.ErrStandby))
	if !ok || got.Status != 409 || got.Code != "standby" || !strings.Contains(got.Message, "active node") {
		t.Errorf("%+v %v", got, ok)
	}
}

// Nobody could be asked whether the pair would still hear itself: the record of the commit and of the rollback says so, and the one of another change does not.
func TestAnUncheckedPathIsInTheAuditLog(t *testing.T) {
	h, cs, _ := newConfigHarness(t)
	cs.SetHAPathCheck(func(config.Config) error { return cfgstore.ErrPathsUnchecked })
	admin := h.login("alice")
	pair := func(peer string, port int) config.Config {
		c := testCfg(port)
		c.Listen.Address, c.RTPEngine.MediaAddresses = "192.0.2.20", []string{"192.0.2.20"}
		c.Interfaces = []config.Interface{
			{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
			{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
			{Name: "eno3", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/29"}},
		}
		c.HA = &config.HA{NodeID: 1, Link: config.HAPath{Local: "172.16.0.1", Peer: peer}, Second: config.HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"}, VIPs: []string{"192.0.2.20/24"}, Gateway: "192.0.2.1", OnFenceFailure: "hold"}
		return c
	}
	last := func(action string) map[string]string {
		t.Helper()
		var d map[string]string
		for _, r := range h.records(100) { // the newest is the first
			if r.Action == action {
				d = r.Detail
				break
			}
		}
		if d["version"] == "" {
			t.Fatalf("no record of %s: %v", action, d)
		}
		return d
	}
	for i, s := range []struct {
		peer string
		port int
		want string
	}{{"172.16.0.2", 5060, ""}, {"172.16.0.3", 5060, "unchecked"}, {"172.16.0.3", 5061, ""}} {
		if r := h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Revision: cs.CandidateRevision(), Config: pair(s.peer, s.port)}); r.status != 200 {
			t.Fatal(r.status, string(r.body))
		}
		if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: cs.CandidateRevision()}); r.status != 200 {
			t.Fatal(r.status, string(r.body))
		}
		if d := last("config.commit"); d["ha_paths"] != s.want || d["version"] != strconv.Itoa(i+1) {
			t.Errorf("commit %d: %v", i+1, d)
		}
	}
	if r := h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: 1}); r.status != 200 {
		t.Fatal(r.status, string(r.body))
	}
	if d := last("config.rollback"); d["ha_paths"] != "unchecked" {
		t.Error("rollback:", d)
	}
}
