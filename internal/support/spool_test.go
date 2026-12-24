// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testClient(t *testing.T) Client {
	return Client{Spool: t.TempDir(), State: t.TempDir(), Now: func() time.Time { return now }}
}

func (c Client) put(t *testing.T, name string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.State, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func goodRequest() Request {
	return Request{Action: ActionMake, By: "alice", From: now.Add(-DefaultWindow), To: now, What: "no sound\nboth ways", CallID: "a@b"}
}

func TestARequestIsLeftForTheHelperOneAtATime(t *testing.T) {
	c := testClient(t)
	if st, err := c.Status(); err != nil || st.State != StateNone {
		t.Fatalf("%+v %v", st, err)
	}
	id, err := c.Ask(goodRequest(), []byte(`{"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(c.Spool, RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRequest(b, now)
	if err != nil || r.ID != id || r.By != "alice" || !r.From.Equal(now.Add(-DefaultWindow)) {
		t.Fatalf("%+v %v", r, err)
	}
	if b, _ := os.ReadFile(filepath.Join(c.Spool, MetricsFile(id))); string(b) != `{"x":1}` {
		t.Errorf("%q", b)
	}
	if _, err := c.Ask(goodRequest(), nil); !errors.Is(err, ErrBusy) {
		t.Errorf("a second one: %v", err)
	}
	fi, _ := os.Stat(filepath.Join(c.Spool, RequestFile))
	c.Now = func() time.Time { return fi.ModTime().Add(time.Second) }
	if st, _ := c.Status(); st.State != StateWaiting || st.Detail != "" {
		t.Errorf("%+v", st)
	}
	c.Now = func() time.Time { return fi.ModTime().Add(time.Hour) }
	if st, _ := c.Status(); st.State != StateWaiting || !strings.Contains(st.Detail, "osbc-support.path") {
		t.Errorf("%+v", st)
	}
	if err := os.Remove(filepath.Join(c.Spool, RequestFile)); err != nil {
		t.Fatal(err)
	}
	c.Now = func() time.Time { return now }
	c.put(t, StatusFile, Status{State: StateRunning, Started: now.Add(-time.Minute)})
	if _, err := c.Ask(goodRequest(), nil); !errors.Is(err, ErrBusy) {
		t.Errorf("while one runs: %v", err)
	}
	c.put(t, StatusFile, Status{State: StateRunning, Started: now.Add(-time.Hour)}) // the power was lost
	if st, _ := c.Status(); st.State != StateFailed {
		t.Errorf("%+v", st)
	}
}

// Many ask at the same moment, to make one and to delete it: one is taken, and the numbers of the others do not stay.
func TestOnlyOneOfManyRequestsIsTaken(t *testing.T) {
	for range 20 {
		c := testClient(t)
		var mu sync.Mutex
		var taken []string
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Go(func() {
				r, numbers := goodRequest(), []byte(fmt.Sprintf(`{"x":%d}`, i))
				if i%2 == 1 {
					r, numbers = Request{Action: ActionDelete, By: "bob"}, nil
				}
				id, err := c.Ask(r, numbers)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					taken = append(taken, id)
				} else if !errors.Is(err, ErrBusy) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		b, err := os.ReadFile(filepath.Join(c.Spool, RequestFile))
		if err != nil {
			t.Fatal(err)
		}
		r, err := ParseRequest(b, now)
		if err != nil || len(taken) != 1 || r.ID != taken[0] {
			t.Fatalf("%d taken, %+v there, %v", len(taken), r, err)
		}
		want := 1
		if r.Action == ActionMake {
			want = 2
		}
		if ents, _ := os.ReadDir(c.Spool); len(ents) != want {
			t.Fatalf("%s: %v", r.Action, ents)
		}
	}
}

func TestWhatIsNoRequestIsRefused(t *testing.T) {
	id, _ := NewID()
	for name, change := range map[string]func(*Request){
		"no name": func(r *Request) { r.By = "" }, "a name of two lines": func(r *Request) { r.By = "a\nb" }, "no id": func(r *Request) { r.ID = "x" }, "no action": func(r *Request) { r.Action = "" },
		"no time": func(r *Request) { r.From = time.Time{} }, "backwards": func(r *Request) { r.From, r.To = r.To, r.From }, "too long": func(r *Request) { r.From = r.To.Add(-MaxWindow - 1) },
		"the future": func(r *Request) { r.From, r.To = now.Add(time.Hour), now.Add(2*time.Hour) }, "a Call-ID of two lines": func(r *Request) { r.CallID = "a\r\nb" },
		"a long text": func(r *Request) { r.What = strings.Repeat("ä", MaxText+1) }, "a control character": func(r *Request) { r.Expected = "\x1b[2J" },
	} {
		r := goodRequest()
		r.ID = id
		if err := r.Check(now); err != nil {
			t.Fatal(err)
		}
		change(&r)
		if r.Check(now) == nil {
			t.Errorf("%s: taken", name)
		}
	}
	for _, s := range []string{``, `{}`, `{"id":"` + id + `","action":"delete","by":"a","file":"/etc/shadow"}`, `{"id":"` + id + `","action":"delete","by":"a"} x`} {
		if _, err := ParseRequest([]byte(s), now); err == nil {
			t.Errorf("%s: taken", s)
		}
	}
}

func TestTheBundleIsOpenedOnlyWhenItIsThere(t *testing.T) {
	c := testClient(t)
	if _, _, err := c.Open(); !errors.Is(err, ErrNoBundle) {
		t.Errorf("%v", err)
	}
	if err := os.WriteFile(filepath.Join(c.State, BundleFile), []byte("sealed"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.put(t, StatusFile, Status{State: StateDone, Size: 6, Expires: now.Add(time.Hour)})
	f, _, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	_ = f.Close()
	if string(b) != "sealed" {
		t.Errorf("%q", b)
	}
	c.put(t, StatusFile, Status{State: StateDone, Size: 7, Expires: now.Add(time.Hour)})
	if _, _, err := c.Open(); !errors.Is(err, ErrNoBundle) {
		t.Errorf("another size: %v", err)
	}
	c.put(t, StatusFile, Status{State: StateDone, Size: 6, Expires: now.Add(-time.Hour)})
	if _, _, err := c.Open(); !errors.Is(err, ErrNoBundle) {
		t.Errorf("its time is over: %v", err)
	}
	if err := os.WriteFile(filepath.Join(c.State, StatusFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(); err == nil {
		t.Error("rubbish was taken as a status")
	}
}

func TestTheNameOfABundleSaysNothingOfTheSBC(t *testing.T) {
	if n := FileName(now, strings.Repeat("ab", 16)); !strings.HasPrefix(n, "osbc-support-20") || !strings.HasSuffix(n, "-abababab.osbcsup") || !ValidFileName(n) {
		t.Error(n)
	}
}

func TestTheListOfContentsIsWhole(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Contents() {
		if seen[p.ID] || !ValidFileName(p.ID) || p.Title == "" || p.Holds == "" || p.MaxBytes <= 0 {
			t.Errorf("%+v", p)
		}
		seen[p.ID] = true
	}
}

// The console asks for it, to say whose request waits. What is no request is none.
func TestTheRequestThatWaits(t *testing.T) {
	now := time.Now()
	c := Client{Spool: t.TempDir(), State: t.TempDir()}
	if _, ok := c.Pending(); ok {
		t.Error("there is none")
	}
	id, err := c.Ask(Request{Action: ActionMake, By: "alice", From: now.Add(-time.Hour), To: now}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := c.Pending(); !ok || r.ID != id || r.By != "alice" || r.Action != ActionMake {
		t.Errorf("%v %+v", ok, r)
	}
	p := filepath.Join(c.Spool, RequestFile)
	if err := os.WriteFile(p, []byte(`{"id":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Pending(); ok {
		t.Error("a request without an id was taken")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", p); err != nil {
		t.Fatal(err)
	}
	if _, ok := (Client{Spool: filepath.Join(c.Spool, "none")}).Pending(); ok {
		t.Error("a folder that is not there has one")
	}
	if _, ok := c.Pending(); ok {
		t.Error("a link was followed")
	}
}
