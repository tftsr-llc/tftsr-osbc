// SPDX-License-Identifier: AGPL-3.0-only

package trace

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// fakeKamailio is the table and the queue as the control socket gives them.
type fakeKamailio struct {
	mu    sync.Mutex
	table map[string]any
	queue [][2]string
	calls []string
	down  bool
	fail  string // a method and key that fail
}

func (f *fakeKamailio) rpc(method string, args ...any) ([]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.TrimSpace(fmt.Sprintln(append([]any{method}, args...)...)))
	if f.down {
		return nil, errors.New("connection refused")
	}
	if f.fail != "" && strings.HasPrefix(f.calls[len(f.calls)-1], f.fail) {
		return nil, &binrpc.Fault{Code: 500, Reason: "no"}
	}
	switch method {
	case "htable.sets", "htable.seti":
		f.table[args[1].(string)] = args[2]
		return []any{"Ok"}, nil
	case "htable.get":
		v, ok := f.table[args[1].(string)]
		if !ok {
			return nil, &binrpc.Fault{Code: 500, Reason: "Key name doesn't exist in htable."}
		}
		if i, ok := v.(int); ok {
			v = int64(i)
		}
		return []any{binrpc.Struct{{Name: "item", Value: binrpc.Struct{{Name: "name", Value: args[1]}, {Name: "value", Value: v}}}}}, nil
	case "mqueue.fetch":
		if len(f.queue) == 0 {
			return nil, &binrpc.Fault{Code: 404, Reason: "Empty queue"}
		}
		x := f.queue[0]
		f.queue = f.queue[1:]
		return []any{binrpc.Struct{{Name: "key", Value: x[0]}, {Name: "val", Value: x[1]}}}, nil
	}
	return nil, errors.New("unknown")
}

func (f *fakeKamailio) put(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queue = append(f.queue, [2]string{fmt.Sprint(f.table["token"]) + "|1800000001.5|in|udp:192.0.2.1:5060|udp:192.0.2.2:5060|" + call, invite(call).Text})
}

func newTestService() (*Service, *fakeKamailio, *time.Time) {
	k := &fakeKamailio{table: map[string]any{}}
	now := at(0)
	s := NewService(k.rpc)
	s.now = func() time.Time { return now }
	return s, k, &now
}

func TestATraceIsArmedTakenAndEnds(t *testing.T) {
	s, k, now := newTestService()
	k.queue = [][2]string{{"old|1.1|in|udp:192.0.2.1:1|udp:192.0.2.1:1|x", "left over"}}
	if err := s.Start(Filter{Kind: KindNumber, Value: "+13145551234", Minutes: 10}); err != nil {
		t.Fatal(err)
	}
	if k.table["kind"] != "number" || k.table["value"] != "13145551234" || k.table["until"] != int(now.Unix())+600 || k.table["calls"] != 0 || k.table["long"] != 0 || k.table["full"] != 0 || len(k.table["token"].(string)) < 16 {
		t.Errorf("the table: %v", k.table)
	}
	if len(k.queue) != 0 {
		t.Error("what another trace left in the queue is still there")
	}
	if last := k.calls[len(k.calls)-1]; !strings.HasPrefix(last, "htable.seti trace until") {
		t.Errorf("the trace runs before its filter is set: last was %q", last)
	}
	if err := s.Start(Filter{Kind: KindNumber, Value: "911", Minutes: 1}); !errors.Is(err, ErrRunning) {
		t.Errorf("a second trace: %v", err)
	}
	k.put("a")
	s.poll()
	if st := s.State(); !st.Running || len(st.Calls) != 1 || st.Filter.Value != "+13145551234" || !st.Ends.Equal(now.Add(10*time.Minute)) {
		t.Errorf("%+v", st)
	}
	k.table["full"], k.table["long"], k.table["calls"] = 3, 2, 205
	*now = now.Add(10*time.Minute + time.Second)
	k.put("b") // caught in the last second
	s.poll()
	st := s.State()
	if st.Running || st.Ended != "time" || len(st.Calls) != 2 || st.Queue.Full != 3 || st.Queue.Long != 2 || st.Queue.Calls != 5 {
		t.Errorf("after its time: %+v", st)
	}
	if err := s.Clear(); err != nil || s.State().Filter != nil || len(s.State().Calls) != 0 {
		t.Errorf("clear: %v %+v", err, s.State())
	}
	if k.table["until"] != 0 || k.table["value"] != "" {
		t.Errorf("the filter is still in the signalling service: %v", k.table)
	}
}

func TestAnIdleServiceAsksNothing(t *testing.T) {
	s, k, _ := newTestService()
	s.poll()
	if len(k.calls) != 0 {
		t.Errorf("%v", k.calls)
	}
}

func TestARestartOfTheSignallingServiceEndsTheTrace(t *testing.T) {
	s, k, now := newTestService()
	if err := s.Start(Filter{Kind: KindCallID, Value: "a", Minutes: 10}); err != nil {
		t.Fatal(err)
	}
	k.down = true
	*now = now.Add(10 * time.Second)
	s.poll()
	if st := s.State(); !st.Running || st.Problem == "" {
		t.Errorf("while it does not answer: %+v", st)
	}
	k.down, k.table = false, map[string]any{}
	*now = now.Add(10 * time.Second)
	s.poll()
	if st := s.State(); st.Running || st.Ended != "restart" || st.Problem != "" {
		t.Errorf("after the restart: %+v", st)
	}
}

func TestATraceThatCannotBeArmedIsNotStarted(t *testing.T) {
	s, k, _ := newTestService()
	k.fail = "htable.sets trace value"
	if err := s.Start(Filter{Kind: KindCallID, Value: "a", Minutes: 10}); err == nil || s.State().Running {
		t.Errorf("%v", err)
	}
	if k.table["until"] != 0 {
		t.Errorf("half a trace runs: %v", k.table)
	}
}

func TestTheServiceAsksForNothingElse(t *testing.T) {
	r := restrict(func(string, ...any) ([]any, error) { return nil, nil })
	for _, c := range [][]any{{"core.kill"}, {"htable.sets", "stats", "a", "b"}, {"htable.dump", "trace"}, {"mqueue.fetch", "cap0"}, {"mqueue.fetch"}, {"htable.seti"}} {
		if _, err := r(c[0].(string), c[1:]...); !errors.Is(err, errNotAllowed) {
			t.Errorf("%v: %v", c, err)
		}
	}
	if _, err := r("mqueue.fetch", "trace"); err != nil {
		t.Error(err)
	}
}

func TestTheSocketOfTheService(t *testing.T) {
	s, k, _ := newTestService()
	dir, err := shortDir(t)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "t.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, path) }()
	c := NewClient(path)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err = c.State(ctx); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := c.Start(ctx, Filter{Kind: "x"}); err == nil {
		t.Error("a bad filter was taken")
	}
	if err := c.Start(ctx, Filter{Kind: KindCallID, Value: "a", Minutes: 1}); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(ctx, Filter{Kind: KindCallID, Value: "a", Minutes: 1}); !errors.Is(err, ErrRunning) {
		t.Errorf("a second one: %v", err)
	}
	k.put("a")
	var st State
	for len(st.Calls) == 0 && time.Now().Before(deadline) {
		st, _ = c.State(ctx)
		time.Sleep(10 * time.Millisecond)
	}
	if len(st.Calls) != 1 {
		t.Fatalf("%+v", st)
	}
	call, err := c.Call(ctx, st.Calls[0].ID)
	if err != nil || len(call.Ladder) != 1 || call.CallID != "a" {
		t.Errorf("%+v %v", call, err)
	}
	if _, err := c.Call(ctx, "000000000000000000000000"); !errors.Is(err, ErrNoCall) {
		t.Errorf("no such call: %v", err)
	}
	if err := c.Clear(ctx); err != nil {
		t.Error(err)
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Error(err)
	}
	if k.table["until"] != 0 {
		t.Error("the trace still runs after the service ended")
	}
}
