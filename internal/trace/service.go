// SPDX-License-Identifier: AGPL-3.0-only

package trace

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

const (
	pollEvery  = 200 * time.Millisecond
	checkEvery = 5 * time.Second // how often the service looks whether the signalling service still has the trace
	maxFetch   = 2000            // copies one poll takes
	drainGrace = 2 * time.Second // after the end the queue is still read for this long
)

var (
	// ErrRunning refuses a second trace.
	ErrRunning = errors.New("trace: a trace is running: end it first")
	// ErrNoCall is a call the trace does not have.
	ErrNoCall = errors.New("trace: the trace has no such call")

	errNotAllowed = errors.New("trace: that command of the control socket is not one the service makes")
)

// QueueStats count what the signalling service did not copy.
type QueueStats struct {
	Long  int `json:"long"`  // messages over the size
	Full  int `json:"full"`  // messages for which the queue had no place
	Calls int `json:"calls"` // calls over the limit
}

// State is what the page shows. Filter is nil when there is no trace.
type State struct {
	Running bool       `json:"running"`
	Filter  *Filter    `json:"filter,omitempty"`
	Started time.Time  `json:"started,omitzero"`
	Ends    time.Time  `json:"ends,omitzero"`
	Ended   string     `json:"ended,omitempty"`   // why it is over: time, restart (of the signalling service)
	Problem string     `json:"problem,omitempty"` // the signalling service does not answer
	Stats   Stats      `json:"stats"`
	Queue   QueueStats `json:"queue"`
	Calls   []CallInfo `json:"calls"`
}

// Service starts and ends the trace in the signalling service and keeps what it catches, in memory only.
type Service struct {
	rpc binrpc.RPC
	now func() time.Time

	mu      sync.Mutex
	store   *Store
	filter  *Filter
	token   string
	started time.Time
	ends    time.Time
	checked time.Time
	ended   string
	problem string
	queue   QueueStats
}

// NewService is a service with no trace, on the control socket of the signalling service.
func NewService(rpc binrpc.RPC) *Service {
	return &Service{rpc: restrict(rpc), now: time.Now, store: NewStore(DefaultLimits)}
}

// restrict lets through the commands the service needs, on its own table and queue: the control socket can do much more.
func restrict(rpc binrpc.RPC) binrpc.RPC {
	return func(method string, args ...any) ([]any, error) {
		n, name := 0, Table
		switch method {
		case "htable.sets", "htable.seti":
			n = 3
		case "htable.get":
			n = 2
		case "mqueue.fetch":
			n, name = 1, Queue
		}
		if n == 0 || len(args) != n || args[0] != any(name) {
			return nil, errNotAllowed
		}
		return rpc(method, args...)
	}
}

func (s *Service) set(key string, v any) error {
	method := "htable.sets"
	if _, ok := v.(int); ok {
		method = "htable.seti"
	}
	if _, err := s.rpc(method, Table, key, v); err != nil {
		return fmt.Errorf("trace: the signalling service did not take the trace: %w", err)
	}
	return nil
}

// Start arms a trace; what an earlier one kept is forgotten.
func (s *Service) Start(f Filter) error {
	if err := f.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running() {
		return ErrRunning
	}
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	token, value := hex.EncodeToString(raw[:]), f.Value
	if f.Kind == KindNumber {
		value = strings.TrimPrefix(value, "+") // the script compares digits
	}
	if err := s.disarm(); err != nil {
		return err
	}
	s.forget()
	for _, kv := range []struct {
		k string
		v any
	}{{"kind", f.Kind}, {"value", value}, {"token", token}, {"calls", 0}, {"long", 0}, {"full", 0}} {
		if err := s.set(kv.k, kv.v); err != nil {
			_ = s.disarm()
			return err
		}
	}
	now := s.now()
	ends := now.Add(time.Duration(f.Minutes) * time.Minute)
	if err := s.set("until", int(ends.Unix())); err != nil { // last: the trace runs from here
		_ = s.disarm()
		return err
	}
	s.filter, s.token, s.started, s.ends, s.checked = &f, token, now, ends, now
	return nil
}

func (s *Service) running() bool { return s.filter != nil && s.ended == "" }

// disarm ends the trace in the signalling service, takes the filter out of it and empties the queue: a copy there still has its body.
func (s *Service) disarm() error {
	if err := s.set("until", 0); err != nil {
		return err
	}
	if err := s.set("value", ""); err != nil {
		return err
	}
	for range 2 * QueueSize {
		_, _, ok, err := s.fetch()
		if err != nil {
			return err
		}
		if !ok {
			break
		}
	}
	return nil
}

func (s *Service) forget() {
	s.store, s.filter, s.token = NewStore(DefaultLimits), nil, ""
	s.started, s.ends, s.checked = time.Time{}, time.Time{}, time.Time{}
	s.ended, s.problem, s.queue = "", "", QueueStats{}
}

// Clear ends the trace and forgets what it kept, also when the signalling service does not answer (the trace then ends there by its time).
func (s *Service) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forget()
	return s.disarm()
}

func (s *Service) fetch() (key, val string, ok bool, err error) {
	v, err := s.rpc("mqueue.fetch", Queue)
	if err != nil {
		var f *binrpc.Fault
		if errors.As(err, &f) && f.Code == 404 {
			return "", "", false, nil
		}
		return "", "", false, fmt.Errorf("trace: the queue was not read: %w", err)
	}
	if len(v) != 1 {
		return "", "", false, errors.New("trace: the queue gave something that is not a message")
	}
	st, isStruct := v[0].(binrpc.Struct)
	if !isStruct {
		return "", "", false, errors.New("trace: the queue gave something that is not a message")
	}
	return st.String("key"), st.String("val"), true, nil
}

// get reads a number of the table; ok is false when the table has none of that name.
func (s *Service) get(key string) (n int, ok bool, err error) {
	v, err := s.rpc("htable.get", Table, key)
	var f *binrpc.Fault
	if errors.As(err, &f) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if len(v) == 1 {
		if st, isStruct := v[0].(binrpc.Struct); isStruct {
			return int(st.Struct("item").Int("value")), true, nil
		}
	}
	return 0, false, errors.New("trace: the table gave something that is not a value")
}

// poll takes what the queue holds and sees whether the trace is over.
func (s *Service) poll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.filter == nil || (s.ended != "" && s.now().After(s.ends.Add(drainGrace))) {
		return
	}
	for range maxFetch {
		key, val, ok, err := s.fetch()
		if err != nil {
			s.problem = "the signalling service does not answer"
			return
		}
		if !ok {
			break
		}
		if c, err := ParseCopy(s.token, key, val); err == nil {
			s.store.Add(c)
		}
	}
	s.problem = ""
	now := s.now()
	over := !now.Before(s.ends)
	if s.ended != "" || (!over && now.Sub(s.checked) < checkEvery) {
		return
	}
	s.checked = now
	until, ok, err := s.get("until")
	if err != nil {
		s.problem = "the signalling service does not answer"
		return
	}
	if !ok || int64(until) != s.ends.Unix() {
		s.ended = "restart" // its table is new: the filter is gone with the old one
		return
	}
	s.count()
	if over {
		s.ended = "time"
	}
}

func (s *Service) count() {
	for key, to := range map[string]*int{"long": &s.queue.Long, "full": &s.queue.Full, "calls": &s.queue.Calls} {
		if n, ok, err := s.get(key); err == nil && ok {
			if key == "calls" {
				n = max(0, n-DefaultLimits.Calls)
			}
			*to = n
		}
	}
}

// State is the trace as it is now.
func (s *Service) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{Running: s.running(), Started: s.started, Ends: s.ends, Ended: s.ended, Problem: s.problem, Stats: s.store.Stats(), Queue: s.queue, Calls: s.store.Calls()}
	if s.filter != nil {
		f := *s.filter
		st.Filter = &f
	}
	return st
}

// Call is one call of the trace.
func (s *Service) Call(id string) (Call, bool) {
	s.mu.Lock()
	st := s.store
	s.mu.Unlock()
	return st.Call(id)
}

// loop polls until ctx ends, then ends the trace in the signalling service.
func (s *Service) loop(ctx context.Context) {
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = s.Clear()
			return
		case <-t.C:
			s.poll()
		}
	}
}
