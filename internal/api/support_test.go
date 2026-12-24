// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

type supportRig struct {
	*harness
	c support.Client
}

func init() { bundlePoll = 5 * time.Millisecond } // once: the goroutines of one test read it in the next

func newSupportRig(t *testing.T) supportRig {
	t.Helper()
	r := supportRig{c: support.Client{Spool: t.TempDir(), State: t.TempDir()}}
	r.harness = newHarnessWith(t, func(d *Deps) {
		r.c.Now = d.Now
		d.Support = &r.c
		d.HAInfo = func() HAInfo { return HAInfo{Configured: true, NodeID: 2, PeerAddress: "10.0.0.6"} }
	})
	return r
}

// finish does what the helper does.
func (r supportRig) finish(state string, body string) (support.Request, support.Status) {
	r.t.Helper()
	p := filepath.Join(r.c.Spool, support.RequestFile)
	b, err := os.ReadFile(p) //nolint:gosec // in a folder of the test
	if err != nil {
		r.t.Fatal(err)
	}
	req, err := support.ParseRequest(b, r.c.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		r.t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	st := support.Status{State: state, ID: req.ID, By: req.By, Detail: "the reason", Name: "osbc-support-20261223-120000-abababab.osbcsup", Size: int64(len(body)), SHA256: hex.EncodeToString(sum[:]), Expires: r.c.Now().Add(time.Hour)}
	if err := os.WriteFile(filepath.Join(r.c.State, support.BundleFile), []byte(body), 0o600); err != nil {
		r.t.Fatal(err)
	}
	b, _ = json.Marshal(st)
	root, err := os.OpenRoot(r.c.State)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := support.WriteFile(root, support.StatusFile, b); err != nil {
		r.t.Fatal(err)
	}
	return req, st
}

func TestOnlyAnAdministratorHasTheSupportBundle(t *testing.T) {
	r := newSupportRig(t)
	for _, who := range []string{"oscar", "vera", "ada", ""} {
		tok, want := "", 401
		if who != "" {
			tok, want = r.login(who), 403
		}
		for _, x := range [][2]string{{"GET", "/v1/support/bundle"}, {"POST", "/v1/support/bundle"}, {"DELETE", "/v1/support/bundle"}, {"GET", "/v1/support/bundle/download"}} {
			var body any
			if x[0] == "POST" {
				body = SupportRequest{}
			}
			if got := r.do(x[0], x[1], tok, body); got.status != want {
				t.Errorf("%s %s %s: %d", who, x[0], x[1], got.status)
			}
		}
	}
	if ents, _ := os.ReadDir(r.c.Spool); len(ents) != 0 {
		t.Error("a request was left")
	}
}

func TestABundleIsMadeAndDownloadedOnTheRecord(t *testing.T) {
	r := newSupportRig(t)
	admin := r.login("alice")
	got := r.do("GET", "/v1/support/bundle", admin, nil)
	if j := got.json(t); got.status != 200 || j["node_id"] != 2.0 || j["peer"] != "10.0.0.6" || j["test_key"] != true || len(j["contents"].([]any)) != len(support.Contents()) || j["status"].(map[string]any)["state"] != "none" {
		t.Fatalf("%d %s", got.status, got.body)
	}
	if got := r.do("GET", "/v1/support/bundle/download", admin, nil); got.status != 404 {
		t.Errorf("no bundle: %d", got.status)
	}
	got = r.do("POST", "/v1/support/bundle", admin, SupportRequest{CallID: "a@b", What: "no sound"})
	if got.status != 200 {
		t.Fatalf("%d %s", got.status, got.body)
	}
	if got := r.do("POST", "/v1/support/bundle", admin, SupportRequest{}); got.status != 409 || got.errCode(t) != "busy" {
		t.Errorf("a second one: %d %s", got.status, got.body)
	}
	if b, err := os.ReadFile(filepath.Join(r.c.Spool, support.MetricsFile(got.json(t)["id"].(string)))); err != nil || !strings.HasPrefix(string(b), `{"dashboards":[`) {
		t.Errorf("the numbers of the charts: %.60s %v", b, err)
	}
	body := strings.Repeat("sealed ", 100000) // more than one piece
	req, st := r.finish(support.StateDone, body)
	if req.By != "alice" || req.CallID != "a@b" || req.What != "no sound" || req.To.Sub(req.From) != support.DefaultWindow {
		t.Errorf("%+v", req)
	}
	got = r.do("GET", "/v1/support/bundle/download", admin, nil)
	if got.status != 200 || string(got.body) != body {
		t.Fatalf("%d, %d bytes", got.status, len(got.body))
	}
	want := map[string]string{"support.make": "", "support.made": st.SHA256, "support.download": st.SHA256}
	for end := time.Now().Add(5 * time.Second); len(want) > 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		for _, e := range r.records(50) {
			if sum, ok := want[e.Action]; ok && e.Actor == "alice" && e.Result == "ok" && e.Target == st.ID && e.Detail["sha256"] == sum {
				delete(want, e.Action)
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("not in the audit log: %v\n%s", want, r.auditText())
	}
	if strings.Contains(r.auditText(), "no sound") {
		t.Error("the words of the person are in the audit log")
	}
	if got := r.do("DELETE", "/v1/support/bundle", admin, nil); got.status != 200 {
		t.Errorf("%d %s", got.status, got.body)
	}
	if req, _ := r.finish(support.StateNone, ""); req.Action != support.ActionDelete || req.By != "alice" {
		t.Errorf("%+v", req)
	}
}

func TestABundleThatFailsIsOnTheRecord(t *testing.T) {
	r := newSupportRig(t)
	if got := r.do("POST", "/v1/support/bundle", r.login("alice"), SupportRequest{}); got.status != 200 {
		t.Fatalf("%d %s", got.status, got.body)
	}
	r.finish(support.StateFailed, "")
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if s := r.auditText(); strings.Contains(s, "support.made") && strings.Contains(s, "the reason") {
			return
		}
	}
	t.Error(r.auditText())
}

// made has the records of the ends in the audit log: the id, and what became of it.
func (r supportRig) made(want map[string]string) {
	r.t.Helper()
	got := map[string]string{}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		clear(got)
		for _, e := range r.records(100) {
			if e.Action == "support.made" && e.Actor == "alice" && e.Role == "admin" && e.Source == "127.0.0.1" {
				got[e.Target] = e.Result + e.Detail["sha256"] + e.Detail["reason"]
			}
		}
		if maps.Equal(got, want) {
			if _, err := os.Stat(filepath.Join(r.c.Spool, askedFile)); err == nil {
				continue
			}
			return
		}
	}
	r.t.Errorf("%v, not %v", got, want)
}

// The service is restarted while a bundle is made, and another request follows at once: each end is on the record.
func TestNoEndOfABundleIsLost(t *testing.T) {
	r := newSupportRig(t)
	admin := r.login("alice")
	ask := func() string {
		t.Helper()
		got := r.do("POST", "/v1/support/bundle", admin, SupportRequest{})
		if got.status != 200 {
			t.Fatalf("%d %s", got.status, got.body)
		}
		return got.json(t)["id"].(string)
	}
	// nobody looks while the next one is made: what the helper says of the first is written over
	r.srv.teller.mu.Lock()
	r.srv.teller.going = true
	r.srv.teller.mu.Unlock()
	want, ends := map[string]string{}, []support.End{}
	for i := range 3 {
		id := ask()
		_, st := r.finish(support.StateDone, strings.Repeat("sealed", i+1))
		st.End()
		ends = append(ends, st.Ends...)
		want[id] = "ok" + st.SHA256
	}
	lost := ask()
	_, st := r.finish(support.StateDone, "the one that stays")
	st.ID = "0"
	ends = append(ends, support.End{ID: lost, By: "alice", State: support.StateFailed, Detail: "less than 1 GB"})
	st.Ends = ends
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(r.c.State, support.StatusFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	want[lost] = "errorless than 1 GB"
	if got := r.do("GET", "/v1/support/bundle", admin, nil).json(t); got["refused"].(map[string]any)["id"] != lost || got["status"].(map[string]any)["ends"] != nil {
		t.Errorf("%v", got)
	}
	deps := r.srv.deps // the service starts again
	deps.Extra = nil
	if _, err := New(deps); err != nil {
		t.Fatal(err)
	}
	r.made(want)
}

// While the audit log takes nothing, who asked stays on the disk: it is recorded when the service starts again.
func TestARequestWaitsForTheAuditLog(t *testing.T) {
	r := newSupportRig(t)
	id := r.do("POST", "/v1/support/bundle", r.login("alice"), SupportRequest{}).json(t)["id"].(string)
	if err := r.log.Close(); err != nil {
		t.Fatal(err)
	}
	r.finish(support.StateDone, "sealed")
	time.Sleep(20 * bundlePoll)
	if b, err := os.ReadFile(filepath.Join(r.c.Spool, askedFile)); err != nil || !strings.Contains(string(b), id) {
		t.Errorf("who asked is forgotten: %s %v", b, err)
	}
}

func TestOneOfManyRequestsAtOnceIsTaken(t *testing.T) {
	r := newSupportRig(t)
	admin := r.login("alice")
	var ok, busy atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			switch got := r.do("POST", "/v1/support/bundle", admin, SupportRequest{}); got.status {
			case 200:
				ok.Add(1)
			case 409:
				busy.Add(1)
			}
		})
	}
	wg.Wait()
	list, err := readAsked(&r.c)
	if ok.Load() != 1 || busy.Load() != 11 || err != nil || len(list) != 1 {
		t.Errorf("%d taken, %d refused, %d waiting, %v", ok.Load(), busy.Load(), len(list), err)
	}
}

func TestAnEndThatNobodyKnowsIsOnTheRecord(t *testing.T) {
	r := newSupportRig(t)
	id := r.do("POST", "/v1/support/bundle", r.login("alice"), SupportRequest{}).json(t)["id"].(string)
	if err := os.Remove(filepath.Join(r.c.Spool, support.RequestFile)); err != nil {
		t.Fatal(err)
	}
	r.clk.advance(tellLimit + time.Second)
	r.made(map[string]string{id: "errorits end is not known: see the journal of osbc-support.service"})
}

func TestARequestForABundleIsChecked(t *testing.T) {
	r := newSupportRig(t)
	admin := r.login("alice")
	from := r.c.Now().Add(-8 * 24 * time.Hour)
	later := r.c.Now().Add(time.Hour)
	for name, q := range map[string]SupportRequest{"too long": {From: &from}, "the future": {From: &later}, "a long text": {What: strings.Repeat("x", support.MaxText+1)}, "a Call-ID of two lines": {CallID: "a\nb"}} {
		if got := r.do("POST", "/v1/support/bundle", admin, q); got.status != 422 {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
	}
	h := newHarnessWith(t, func(*Deps) {})
	if got := h.do("GET", "/v1/support/bundle", h.login("alice"), nil); got.status != 404 || got.errCode(t) != "not_available" {
		t.Errorf("a host without the helper: %d %s", got.status, got.body)
	}
}

func TestNoBundleLeavesTheSBCOffTheRecord(t *testing.T) {
	r := newSupportRig(t)
	admin := r.login("alice")
	if got := r.do("POST", "/v1/support/bundle", admin, SupportRequest{}); got.status != 200 {
		t.Fatalf("%d %s", got.status, got.body)
	}
	r.finish(support.StateDone, "sealed")
	if err := r.log.Close(); err != nil {
		t.Fatal(err)
	}
	if got := r.do("GET", "/v1/support/bundle/download", admin, nil); got.status != 503 && got.status != 500 || strings.Contains(string(got.body), "sealed") {
		t.Errorf("a download that cannot be recorded: %d %s", got.status, got.body)
	}
}

// slowReader takes the first piece and then waits until it is let go.
type slowReader struct {
	*httptest.ResponseRecorder
	begun, on chan struct{}
	once      sync.Once
}

func (w *slowReader) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.begun); <-w.on })
	return w.ResponseRecorder.Write(p)
}

func TestOneDownloadAtATimeAndNoFloodOfRecords(t *testing.T) {
	r := newSupportRig(t)
	admin := r.login("alice")
	if got := r.do("POST", "/v1/support/bundle", admin, SupportRequest{}); got.status != 200 {
		t.Fatalf("%d %s", got.status, got.body)
	}
	r.finish(support.StateDone, "sealed")
	w := &slowReader{ResponseRecorder: httptest.NewRecorder(), begun: make(chan struct{}), on: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		q := httptest.NewRequestWithContext(context.Background(), "GET", "/v1/support/bundle/download", nil)
		q.Header.Set("Authorization", "Bearer "+admin)
		q.RemoteAddr = "127.0.0.1:40000"
		r.srv.ServeHTTP(w, q)
	}()
	<-w.begun
	if got := r.do("GET", "/v1/support/bundle/download", admin, nil); got.status != 409 || got.errCode(t) != "busy" {
		t.Errorf("a second download beside the first: %d %s", got.status, got.body)
	}
	close(w.on)
	<-done
	if w.Body.String() != "sealed" {
		t.Errorf("the first: %q", w.Body.String())
	}
	limited := 0
	for range 2 * writeBurst {
		switch got := r.do("GET", "/v1/support/bundle/download", admin, nil); got.status {
		case 200:
		case 429:
			limited++
		default:
			t.Fatalf("%d %s", got.status, got.body)
		}
	}
	if limited == 0 {
		t.Error("one account can fill the audit log with downloads")
	}
}

// slowLine takes each write (32 KB) in a time of its own, and no more when the time the server gave is over.
type slowLine struct {
	http.ResponseWriter
	took  time.Duration
	limit time.Time
}

func (w *slowLine) SetWriteDeadline(t time.Time) error { w.limit = t; return nil }

func (w *slowLine) Write(p []byte) (int, error) {
	if left := time.Until(w.limit); left < w.took {
		time.Sleep(max(left, 0))
		return 0, os.ErrDeadlineExceeded
	}
	time.Sleep(w.took)
	return w.ResponseWriter.Write(p)
}

func TestASlowDownloadEndsSomeTime(t *testing.T) {
	const size = 16 << 20
	want := writeTimeout + size/slowestRate*time.Second
	for name, c := range map[string]struct {
		took time.Duration // for a write, eight to a piece
		all  bool
	}{"a line that is quick enough": {100 * time.Millisecond, true}, "each piece is in time, and all of them are not": {5 * time.Second, false}, "one that stands still": {time.Hour, false}} {
		synctest.Test(t, func(t *testing.T) {
			start, w := time.Now(), httptest.NewRecorder()
			Stream{Size: size, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", size)))}.send(&slowLine{ResponseWriter: w, took: c.took}, nil)
			if d := time.Since(start); d > want || (w.Body.Len() == size) != c.all {
				t.Errorf("%s: %d bytes after %v, at most %v", name, w.Body.Len(), d, want)
			}
		})
	}
}

// A bundle goes out for minutes: it ends when the session does, or when the user is no administrator any more, and the next download can begin.
func TestTheDownloadOfABundleEndsWithTheRightToIt(t *testing.T) {
	old := streamCheck
	streamCheck = 100 * time.Millisecond
	t.Cleanup(func() { streamCheck = old })
	const size = 30 << 20
	for what, end := range map[string]func(h *harness, tok string) int{
		"logout": func(h *harness, tok string) int { return h.do("POST", "/v1/logout", tok, nil).status },
		"a lower role": func(h *harness, _ string) int {
			return h.do("PATCH", "/v1/users/bob", h.login("alice"), UserPatchRequest{Role: "operator"}).status
		},
	} {
		t.Run(what, func(t *testing.T) {
			r := newSupportRig(t)
			h := r.harness
			if got := h.do("POST", "/v1/support/bundle", h.login("alice"), SupportRequest{}); got.status != 200 {
				t.Fatal(got.status)
			}
			r.finish(support.StateDone, strings.Repeat("x", size))
			h.user("bob", auth.RoleAdmin)
			tok := h.login("bob")
			got := make(chan int, 1)
			go func() { got <- len(h.do("GET", "/v1/support/bundle/download", tok, nil).body) }()
			time.Sleep(500 * time.Millisecond)
			if st := end(h, tok); st/100 != 2 {
				t.Fatal(st)
			}
			if n := <-got; n == 0 || n >= size/2 {
				t.Errorf("%d of %d bytes", n, size)
			}
			if r := h.do("GET", "/v1/support/bundle/download", h.login("alice"), nil); r.status != 200 || len(r.body) != size {
				t.Errorf("the next one: %d, %d bytes", r.status, len(r.body))
			}
		})
	}
}
