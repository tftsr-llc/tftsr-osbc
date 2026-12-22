// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
)

var cdrT0 = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

func cdrRec(n int, mut ...func(*cdr.Record)) cdr.Record {
	start := cdrT0.Add(time.Duration(n) * time.Minute)
	r := cdr.Record{ID: fmt.Sprintf("%024x", n+1), CallID: fmt.Sprintf("call-%d@x", n), StartTime: start, EndTime: start.Add(30 * time.Second), TotalSeconds: 30, DurationSeconds: 25,
		CallerNumber: fmt.Sprintf("+1555000%04d", n), CalledNumber: "15551234567", CalledNumberOriginal: "15551234567", Direction: cdr.DirOutbound, Src: "192.0.2.1:5060", SrcTransport: "udp",
		Status: 200, Answered: true, EndCause: cdr.CauseCallerHangup, EgressTrunk: "carrier-a"}
	for _, m := range mut {
		m(&r)
	}
	return r
}

func cdrRig(t *testing.T, recs ...cdr.Record) *harness {
	t.Helper()
	s, err := cdr.Open(cdr.Options{Dir: t.TempDir(), Now: func() time.Time { return cdrT0.Add(time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := s.Append(recs); err != nil {
		t.Fatal(err)
	}
	return newHarnessWith(t, func(d *Deps) { d.CDR = func() []*cdr.Store { return []*cdr.Store{s} } })
}

func TestCDRRolesAndMasking(t *testing.T) {
	h := cdrRig(t, cdrRec(1), cdrRec(2))
	for who, want := range map[string]struct {
		list, export int
		masked       bool
	}{"alice": {200, 200, false}, "oscar": {200, 200, false}, "vera": {200, 403, true}, "ada": {403, 403, false}} {
		tok := h.login(who)
		got := h.do("GET", "/v1/cdrs", tok, nil)
		if got.status != want.list {
			t.Errorf("%s lists: %d", who, got.status)
			continue
		}
		if want.list == 200 {
			masked := !strings.Contains(string(got.body), "+15550000002") && strings.Contains(string(got.body), "*******0002")
			if masked != want.masked {
				t.Errorf("%s: masked=%v: %s", who, masked, got.body)
			}
			if d := h.do("GET", "/v1/cdrs/"+cdrRec(2).ID, tok, nil); d.status != 200 || strings.Contains(string(d.body), "+15550000002") == want.masked {
				t.Errorf("%s detail: %d %s", who, d.status, d.body)
			}
		}
		if e := h.do("GET", "/v1/cdrs/export", tok, nil); e.status != want.export {
			t.Errorf("%s exports: %d", who, e.status)
		}
		h.clk.advance(3 * time.Second)
	}
	if got := h.do("GET", "/v1/cdrs", "", nil); got.status != 401 {
		t.Errorf("no token: %d", got.status)
	}
}

func TestCDRListIsNewestFirstAndPaged(t *testing.T) {
	var recs []cdr.Record
	for i := 0; i < 5; i++ {
		recs = append(recs, cdrRec(i))
	}
	h := cdrRig(t, recs...)
	tok := h.login("alice")
	var seen []string
	cursor := ""
	for page := 0; page < 5; page++ {
		path := "/v1/cdrs?limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		got := h.do("GET", path, tok, nil)
		if got.status != 200 {
			t.Fatalf("%d %s", got.status, got.body)
		}
		var body struct {
			Records []struct {
				ID string `json:"id"`
			} `json:"records"`
			Next string `json:"next_cursor"`
		}
		if err := json.Unmarshal(got.body, &body); err != nil {
			t.Fatal(err)
		}
		for _, r := range body.Records {
			seen = append(seen, r.ID)
		}
		if cursor = body.Next; cursor == "" {
			break
		}
	}
	if len(seen) != 5 || seen[0] != cdrRec(4).ID || seen[4] != cdrRec(0).ID {
		t.Fatalf("%v", seen)
	}
}

func TestCDRRefusesBadQueries(t *testing.T) {
	h := cdrRig(t, cdrRec(1))
	tok := h.login("alice")
	for _, q := range []string{"limit=0", "limit=5000", "limit=x", "number=abc", "bogus=1", "direction=sideways", "from=yesterday", "cursor=!!!", "number=1&number=2"} {
		if got := h.do("GET", "/v1/cdrs?"+q, tok, nil); got.status != 400 && got.status != 422 {
			t.Errorf("%s: %d %s", q, got.status, got.body)
		}
	}
	if got := h.do("GET", "/v1/cdrs/not-an-id", tok, nil); got.status != 404 {
		t.Errorf("a bad id: %d", got.status)
	}
	if got := h.do("GET", "/v1/cdrs/"+strings.Repeat("0", 24), tok, nil); got.status != 404 {
		t.Errorf("an unknown id: %d", got.status)
	}
}

func TestAViewerCannotProbeNumbersThroughTheFilter(t *testing.T) {
	h := cdrRig(t, cdrRec(1))
	if got := h.do("GET", "/v1/cdrs?number=5550", h.login("vera"), nil); got.status != 403 {
		t.Errorf("a masked reader filters by number: %d %s", got.status, got.body)
	}
	if got := h.do("GET", "/v1/cdrs?number=5550", h.login("oscar"), nil); got.status != 200 {
		t.Errorf("an operator: %d", got.status)
	}
}

func TestCDRExportIsCSVProtectedAndAudited(t *testing.T) {
	h := cdrRig(t, cdrRec(1, func(r *cdr.Record) { r.CallerNumber = "=cmd|calc"; r.Reason = "+SUM(1)" }), cdrRec(2))
	got := h.do("GET", "/v1/cdrs/export?from=2026-11-29T00:00:00Z", h.login("alice"), nil)
	if got.status != 200 || !strings.HasPrefix(got.header.Get("Content-Type"), "text/csv") {
		t.Fatalf("%d %v", got.status, got.header)
	}
	body := string(got.body)
	if !strings.HasPrefix(body, "id,") || strings.Count(body, "\r\n") != 3 {
		t.Fatalf("%q", body)
	}
	if strings.Contains(body, ",=cmd") || strings.Contains(body, ",+SUM") || !strings.Contains(body, "'=cmd") {
		t.Fatalf("a formula is not neutralised: %q", body)
	}
	found := false
	for _, r := range h.records(20) {
		if r.Action == "cdrs.export" && r.Actor == "alice" && r.Detail["rows"] == "2" && r.Detail["filter"] == "from" {
			found = true
		}
	}
	if !found {
		t.Fatalf("not audited: %+v", h.records(6))
	}
	// a second one at once is too soon
	if again := h.do("GET", "/v1/cdrs/export", h.login("alice"), nil); again.status != 429 {
		t.Fatalf("%d", again.status)
	}
	// an empty export still has its header
	h.clk.advance(5 * time.Second)
	if e := h.do("GET", "/v1/cdrs/export?number=999999", h.login("alice"), nil); e.status != 200 || !strings.HasPrefix(string(e.body), "id,") {
		t.Fatalf("%d %q", e.status, e.body)
	}
}

func TestCDRIsNotAvailableWithoutAStore(t *testing.T) {
	h := newHarness(t)
	if got := h.do("GET", "/v1/cdrs", h.login("alice"), nil); got.status != 404 || !strings.Contains(string(got.body), "not_available") {
		t.Fatalf("%d %s", got.status, got.body)
	}
}

func TestCDRRoutesAreInTheOpenAPIWithTheirPermissions(t *testing.T) {
	h := cdrRig(t)
	doc := string(h.srv.doc)
	for _, want := range []string{`"cdrs.list"`, `"cdrs.get"`, `"cdrs.export"`, `"cdr.read"`, `"cdr.export"`} {
		if !strings.Contains(doc, want) {
			t.Errorf("no %s in the document", want)
		}
	}
}

// M5: the export of the call records has its own limit (one at a time); the budget of audited exports of the configuration cannot leave one of them unrecorded.
func TestCDRExportIsAuditedWhenTheBudgetOfExportsIsSpent(t *testing.T) {
	h := cdrRig(t, cdrRec(1))
	tok := h.login("alice")
	for i := 0; i < exportsActor+20; i++ { // the budget of the audited exports of the configuration is spent
		h.srv.admit(&h.srv.exports, "alice")
	}
	got := h.do("GET", "/v1/cdrs/export", tok, nil)
	if got.status != 200 {
		t.Fatalf("%d %s", got.status, got.body)
	}
	if rec := h.records(1)[0]; rec.Action != "cdrs.export" || rec.Actor != "alice" {
		t.Fatalf("the export was served and not recorded: %+v", rec)
	}
}

func TestCDRExportIsRefusedWhenItCannotBeAudited(t *testing.T) {
	h := cdrRig(t, cdrRec(1))
	tok := h.login("alice")
	_ = h.log.Close()
	got := h.do("GET", "/v1/cdrs/export", tok, nil)
	if got.status != 503 || got.errCode(t) != "audit_unavailable" || strings.Contains(string(got.body), "id,") {
		t.Fatalf("%d %s", got.status, got.body)
	}
}

// M4: a read that finds the store busy, or that runs out of time, is told to try again (503), and an other failure is a fault.
func TestABusyReadIsToldToTryAgain(t *testing.T) {
	h := cdrRig(t, cdrRec(1))
	for _, err := range []error{cdr.ErrBusy, context.DeadlineExceeded, fmt.Errorf("wrapped: %w", cdr.ErrBusy)} {
		var e *Error
		ok := errors.As(h.srv.cdrReadError(err, "x"), &e)
		if !ok || e.Status != 503 || e.Code != "busy" || e.RetryAfter == 0 {
			t.Errorf("%v: %+v", err, e)
		}
	}
	var e *Error
	if ok := errors.As(h.srv.cdrReadError(errors.New("disk"), "x"), &e); !ok || e.Status != 500 {
		t.Errorf("a fault: %+v", e)
	}
}

func TestAReadOfTheRecordsIsForTheLoginThatAsked(t *testing.T) {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/v1/cdrs", nil)
	if got := cdr.ActorOf(cdrReadContext(&Call{R: r, actor: "alice", Source: "192.0.2.1"})); got != "alice" {
		t.Errorf("%q", got)
	}
	if got := cdr.ActorOf(cdrReadContext(&Call{R: r, Source: "192.0.2.1"})); got != "192.0.2.1" {
		t.Errorf("%q", got)
	}
}
