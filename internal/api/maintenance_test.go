// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// fakeSBC plays the helper and the published status.
type fakeSBC struct {
	released   []string
	releaseErr error
	releasedAt time.Time
	rec        maint.Record
	recErr     error
	st         sigstatus.Status
	stErr      error
	err        error
	asked      []int
	ended      []string
	now        func() time.Time
	block      chan struct{}
	entered    chan struct{}
}

func (f *fakeSBC) Quiesce(code int) error {
	f.asked = append(f.asked, code)
	if f.entered != nil {
		f.entered <- struct{}{}
		<-f.block
	}
	if f.err == nil {
		f.rec = maint.Record{Code: code, Since: f.now()}
	}
	return f.err
}

func (f *fakeSBC) EndCall(id string) error {
	f.ended = append(f.ended, id)
	return f.err
}

func (f *fakeSBC) EndSource(addr string) error {
	f.ended = append(f.ended, "source "+addr)
	return f.err
}

func (f *fakeSBC) Force() error {
	f.asked = append(f.asked, -1)
	return f.err
}

func (f *fakeSBC) Resume() error {
	f.asked = append(f.asked, 0)
	if f.err == nil {
		f.rec = maint.Record{Since: f.now()}
	}
	return f.err
}

// published is a status taken a minute from now, with the service saying what the record asks and this many calls.
func (f *fakeSBC) published(calls int) {
	code, at := f.rec.Code, f.now().Add(time.Minute)
	f.st = sigstatus.Status{Time: at, Maintenance: &code, Kamailio: sigstatus.Service{Present: true, Active: true},
		Relay: sigstatus.Service{Present: true, Active: true}, Ports: &sigstatus.PortUsage{}, Dialogs: &sigstatus.DialogsInfo{Time: at, Count: calls}}
}

type maintRig struct {
	*harness
	sbc *fakeSBC
	eng *alarm.Engine
}

func newMaintRig(t *testing.T) *maintRig {
	t.Helper()
	f := &fakeSBC{}
	eng, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) {
		f.now = d.Now
		d.Alarms = eng
		d.Maintenance = &Maintenance{Helper: f, Record: func() (maint.Record, error) { return f.rec, f.recErr }}
		d.Signalling = func() (sigstatus.Status, error) { return f.st, f.stErr }
	})
	return &maintRig{harness: h, sbc: f, eng: eng}
}

func TestOnlyAnAdministratorQuiescesAndEveryRoleSeesTheState(t *testing.T) {
	r := newMaintRig(t)
	for _, who := range []string{"alice", "oscar", "vera", "ada"} {
		token := r.login(who)
		got := r.do("GET", "/v1/maintenance", token, nil)
		if got.status != 200 || got.json(t)["state"] != "in-service" {
			t.Errorf("%s: %d %s", who, got.status, got.body)
		}
		if who == "alice" {
			continue
		}
		for _, path := range []string{"/v1/maintenance/quiesce", "/v1/maintenance/cancel"} {
			if res := r.do("POST", path, token, map[string]any{}); res.status != 403 {
				t.Errorf("%s %s: %d", who, path, res.status)
			}
		}
	}
	if got := r.do("GET", "/v1/maintenance", "", nil); got.status != 401 {
		t.Errorf("no token: %d", got.status)
	}
	if len(r.sbc.asked) != 0 {
		t.Errorf("%v", r.sbc.asked)
	}
}

func TestQuiesceUsesTheDefaultAnswerOrTheChosenOneAndIsAudited(t *testing.T) {
	r := newMaintRig(t)
	admin := r.login("alice")
	res := r.do("POST", "/v1/maintenance/quiesce", admin, map[string]any{})
	if res.status != 200 || res.json(t)["state"] != "quiescing" || res.json(t)["code"] != float64(503) {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := r.do("POST", "/v1/maintenance/quiesce", admin, map[string]any{"code": 486}); res.status != 200 || res.json(t)["code"] != float64(486) {
		t.Errorf("%d %s", res.status, res.body)
	}
	for _, code := range []int{200, 603, 1} {
		if res := r.do("POST", "/v1/maintenance/quiesce", admin, map[string]any{"code": code}); res.status != http.StatusUnprocessableEntity {
			t.Errorf("%d: %d %s", code, res.status, res.body)
		}
	}
	res = r.do("POST", "/v1/maintenance/cancel", admin, nil)
	if res.status != 200 || res.json(t)["state"] != "in-service" {
		t.Errorf("%d %s", res.status, res.body)
	}
	if len(r.sbc.asked) != 3 || r.sbc.asked[0] != 503 || r.sbc.asked[1] != 486 || r.sbc.asked[2] != 0 {
		t.Errorf("%v", r.sbc.asked)
	}
	log := r.auditText()
	for _, want := range []string{"maintenance.quiesce", "maintenance.cancel", "486"} {
		if !strings.Contains(log, want) {
			t.Errorf("not in the audit log: %s", want)
		}
	}
}

func TestAHelperThatRefusesOrFailsIsToldApart(t *testing.T) {
	r := newMaintRig(t)
	admin := r.login("alice")
	r.sbc.err = refusedByHelper{errors.New("this SBC is a node of a pair")}
	res := r.do("POST", "/v1/maintenance/quiesce", admin, map[string]any{})
	if res.status != http.StatusConflict || !strings.Contains(string(res.body), "node of a pair") {
		t.Errorf("%d %s", res.status, res.body)
	}
	r.sbc.err = errors.New("the signalling service did not confirm it")
	res = r.do("POST", "/v1/maintenance/cancel", admin, nil)
	if res.status != http.StatusInternalServerError || !strings.Contains(string(res.body), "did not confirm") {
		t.Errorf("%d %s", res.status, res.body)
	}
}

type refusedByHelper struct{ error }

func (refusedByHelper) Is(target error) bool { return target == applyspool.ErrRefused }

// The spool holds one request: a second while one is being handled is told to wait, not written over the first.
func TestOneMaintenanceRequestAtATime(t *testing.T) {
	r := newMaintRig(t)
	admin := r.login("alice")
	r.sbc.entered, r.sbc.block = make(chan struct{}), make(chan struct{})
	first := make(chan int, 1)
	go func() { first <- r.do("POST", "/v1/maintenance/quiesce", admin, map[string]any{}).status }()
	<-r.sbc.entered
	if res := r.do("POST", "/v1/maintenance/cancel", admin, nil); res.status != http.StatusConflict {
		t.Errorf("%d %s", res.status, res.body)
	}
	close(r.sbc.block)
	if code := <-first; code != 200 {
		t.Errorf("%d", code)
	}
}

func TestAHostWithoutTheHelperSaysSo(t *testing.T) {
	h := newHarness(t)
	admin := h.login("alice")
	for _, req := range [][2]string{{"GET", "/v1/maintenance"}, {"POST", "/v1/maintenance/quiesce"}, {"POST", "/v1/maintenance/cancel"}} {
		var body any
		if strings.HasSuffix(req[1], "/quiesce") {
			body = map[string]any{}
		}
		if res := h.do(req[0], req[1], admin, body); res.status != 404 {
			t.Errorf("%v: %d %s", req, res.status, res.body)
		}
	}
}

func (r *maintRig) quiescedAlarm(t *testing.T) *alarm.Alarm {
	t.Helper()
	if err := r.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	for _, a := range r.eng.Active() {
		if a.ID == "maintenance.quiesced" {
			return &a
		}
	}
	return nil
}

func TestACriticalAlarmStandsWhileTheSBCIsQuiesced(t *testing.T) {
	r := newMaintRig(t)
	r.sbc.published(0)
	if a := r.quiescedAlarm(t); a != nil {
		t.Fatalf("in service: %+v", a)
	}
	if err := r.sbc.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	r.sbc.published(2)
	a := r.quiescedAlarm(t)
	if a == nil || a.Severity != alarm.Critical || !strings.Contains(a.Detail, "503") {
		t.Fatalf("%+v", a)
	}
	// no current status: it is still quiesced
	r.sbc.stErr = sigstatus.ErrStale
	if r.quiescedAlarm(t) == nil {
		t.Error("cleared without a status")
	}
	// the record cannot be read: nothing says it ended
	r.sbc.recErr = errors.New("damaged")
	if r.quiescedAlarm(t) == nil {
		t.Error("cleared by a record that cannot be read")
	}
	r.sbc.recErr, r.sbc.stErr = nil, nil
	if err := r.sbc.Resume(); err != nil {
		t.Fatal(err)
	}
	r.sbc.published(0)
	if a := r.quiescedAlarm(t); a != nil {
		t.Errorf("after the cancel: %+v", a)
	}
}

func TestTheDrainOfAQuiesceIsRecordedOnce(t *testing.T) {
	r := newMaintRig(t)
	if err := r.sbc.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	r.sbc.published(1)
	r.quiescedAlarm(t)
	if strings.Contains(r.auditText(), "maintenance.drained") {
		t.Fatal("a call is up")
	}
	r.sbc.published(0)
	r.quiescedAlarm(t)
	r.quiescedAlarm(t)
	if n := strings.Count(r.auditText(), "maintenance.drained"); n != 1 {
		t.Errorf("%d records", n)
	}
}

// The record says nothing, the service says it refuses calls: that is the alarm.
func TestTheAlarmStandsOnWhatTheServiceSaysWhenTheRecordCannotBeRead(t *testing.T) {
	r := newMaintRig(t)
	if err := r.sbc.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	r.sbc.published(1)
	r.sbc.recErr = errors.New("damaged")
	if a := r.quiescedAlarm(t); a == nil || !strings.Contains(a.Detail, "503") {
		t.Errorf("%+v", a)
	}
}

// Taking calls again is not held up by what protects other changes: a full disk or a busy account must not keep an SBC refusing 911.
func TestCancelWorksWhenTheAuditLogCannotTakeRecordsAndIsNotRateLimited(t *testing.T) {
	r := newMaintRig(t)
	admin := r.login("alice")
	for i := 0; i < 45; i++ {
		if res := r.do("POST", "/v1/maintenance/cancel", admin, nil); res.status != 200 {
			t.Fatalf("cancel %d: %d %s", i, res.status, res.body)
		}
	}
	if err := r.log.Close(); err != nil {
		t.Fatal(err)
	}
	if res := r.do("POST", "/v1/maintenance/quiesce", admin, map[string]any{}); res.status != 503 && res.status != 429 {
		t.Errorf("a quiesce that cannot be recorded: %d %s", res.status, res.body)
	}
	n := len(r.sbc.asked)
	if res := r.do("POST", "/v1/maintenance/cancel", admin, nil); res.status != 200 || len(r.sbc.asked) != n+1 {
		t.Errorf("cancel: %d %s", res.status, res.body)
	}
}

func TestAUserWhoMustChangeThePasswordDoesNotSeeTheState(t *testing.T) {
	r := newMaintRig(t)
	if err := r.store.CreateUser(auth.System, "newbie", auth.RoleAdmin, pw); err != nil {
		t.Fatal(err)
	}
	res := r.do("POST", "/v1/login", "", LoginRequest{Username: "newbie", Password: pw})
	token, _ := res.json(t)["token"].(string)
	if res := r.do("GET", "/v1/maintenance", token, nil); res.status != 403 {
		t.Errorf("%d %s", res.status, res.body)
	}
}

func TestWhatWasDoneIsNotReportedAsFailedAndATimeoutSaysItIsUncertain(t *testing.T) {
	r := newMaintRig(t)
	admin := r.login("alice")
	r.sbc.recErr = errors.New("damaged")
	if res := r.do("POST", "/v1/maintenance/quiesce", admin, map[string]any{}); res.status != 200 || res.json(t)["state"] != "unknown" {
		t.Errorf("%d %s", res.status, res.body)
	}
	r.sbc.recErr, r.sbc.err = nil, &applyspool.TimeoutError{After: time.Minute, Taken: true}
	res := r.do("POST", "/v1/maintenance/quiesce", admin, map[string]any{})
	if res.status != http.StatusGatewayTimeout || !strings.Contains(string(res.body), "may still") || strings.Contains(string(res.body), "configuration") {
		t.Errorf("%d %s", res.status, res.body)
	}
	if !strings.Contains(r.auditText(), "uncertain") {
		t.Error("the audit log does not say the outcome is not known")
	}
}

// Force ends the calls that are left, emergency calls included: an administrator, a typed confirmation, an audit record.
func TestForceNeedsTheTypedConfirmationAndAnAdministrator(t *testing.T) {
	r := newMaintRig(t)
	admin := r.login("alice")
	if res := r.do("POST", "/v1/maintenance/quiesce", admin, map[string]any{}); res.status != 200 {
		t.Fatal(string(res.body))
	}
	r.sbc.published(3)
	n := len(r.sbc.asked)
	for _, body := range []map[string]any{{}, {"confirm": "yes"}, {"confirm": "end all calls"}} {
		if res := r.do("POST", "/v1/maintenance/force", admin, body); res.status != 422 || !strings.Contains(string(res.body), "END ALL CALLS") {
			t.Errorf("%v: %d %s", body, res.status, res.body)
		}
	}
	ok := map[string]any{"confirm": "END ALL CALLS"}
	if res := r.do("POST", "/v1/maintenance/force", r.login("oscar"), ok); res.status != 403 {
		t.Errorf("an operator: %d %s", res.status, res.body)
	}
	if len(r.sbc.asked) != n {
		t.Fatalf("calls were ended: %v", r.sbc.asked)
	}
	if res := r.do("POST", "/v1/maintenance/force", admin, ok); res.status != 200 || r.sbc.asked[len(r.sbc.asked)-1] != -1 {
		t.Fatalf("%d %s %v", res.status, res.body, r.sbc.asked)
	}
	if text := r.auditText(); !strings.Contains(text, "maintenance.force") || !strings.Contains(text, `"calls":"3"`) {
		t.Error("the audit log does not say how many calls there were")
	}
}

func TestAnAdministratorEndsOneCall(t *testing.T) {
	r := newMaintRig(t)
	admin := r.login("alice")
	body := map[string]any{"call_id": "a@198.51.100.1"}
	if res := r.do("POST", "/v1/calls/end", r.login("oscar"), body); res.status != 403 || len(r.sbc.ended) != 0 {
		t.Fatalf("an operator: %d %v", res.status, r.sbc.ended)
	}
	for _, bad := range []map[string]any{{}, {"call_id": "a b"}, {"call_id": strings.Repeat("a", 1100)}, {"source": "host.example", "confirm": "END RINGING CALLS"}, {"call_id": "a@h", "source": "192.0.2.1", "confirm": "END RINGING CALLS"}, {"source": "192.0.2.1"}, {"source": "192.0.2.1", "confirm": "END ALL CALLS"}} {
		if res := r.do("POST", "/v1/calls/end", admin, bad); res.status != 422 || len(r.sbc.ended) != 0 {
			t.Errorf("%v: %d %s", bad, res.status, res.body)
		}
	}
	if res := r.do("POST", "/v1/calls/end", admin, body); res.status != 200 || len(r.sbc.ended) != 1 || r.sbc.ended[0] != "a@198.51.100.1" {
		t.Fatalf("%d %s %v", res.status, res.body, r.sbc.ended)
	}
	if text := r.auditText(); !strings.Contains(text, "calls.end") || !strings.Contains(text, "a@198.51.100.1") {
		t.Error("the audit log does not say which call was ended")
	}
	// every ringing call from one address
	if res := r.do("POST", "/v1/calls/end", admin, map[string]any{"source": "192.0.2.1", "confirm": "END RINGING CALLS"}); res.status != 200 || len(r.sbc.ended) != 2 || r.sbc.ended[1] != "source 192.0.2.1" {
		t.Fatalf("%d %s %v", res.status, res.body, r.sbc.ended)
	}
	if text := r.auditText(); !strings.Contains(text, "192.0.2.1") {
		t.Error("the audit log does not say which address was ended")
	}
}

// A shutdown that waits refuses calls with no quiesce on record: the alarm says what is refused.
func TestTheAlarmNamesTheRefusalOfAShutdown(t *testing.T) {
	r := newMaintRig(t)
	r.sbc.published(2)
	code := 503
	r.sbc.st.Maintenance = &code
	a := r.quiescedAlarm(t)
	if a == nil || !strings.Contains(a.Detail, "503") || !strings.Contains(a.Detail, "shutdown") {
		t.Fatalf("%+v", a)
	}
}

func (f *fakeSBC) ReleaseSession(id, confirm, seen string) (time.Time, error) {
	f.released = append(f.released, id+" "+confirm+" "+seen)
	return f.releasedAt, f.releaseErr
}

func (f *fakeSBC) Leftovers() (relay.Leftovers, error) { return relay.Leftovers{}, nil }
