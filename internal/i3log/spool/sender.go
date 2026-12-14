// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

// Poster sends one event to a Logging Service: *i3log.Client.
type Poster interface {
	Send(ctx context.Context, e *i3log.Event) i3log.Result
}

// prober is a Poster that can ask its server whether it is there without sending an event: *i3log.Client.
type prober interface {
	Versions(ctx context.Context) (i3log.Policy, error)
}

// Target is a Logging Service the sender posts to. Targets are in the order of Options.Servers.
type Target struct {
	Name   string
	Poster Poster
}

// SenderOptions tunes the retry. The zero value is the design's: retry after 1 s, doubling to 60 s, jittered.
type SenderOptions struct {
	MinBackoff  time.Duration
	MaxBackoff  time.Duration
	Rand        func() float64 // [0,1): tests
	ReloadEvery time.Duration  // how often an idle sender looks at its queue even without a wake-up (1 s)
	// ProbeEvery is how long a server may go without being spoken to before an idle sender asks it whether it is there (1 min).
	ProbeEvery time.Duration
}

// ServerHealth is the state of one Logging Service, for metrics and the alarm status file. It holds no event content.
type ServerHealth struct {
	Name                string
	Up                  bool // false after a failed attempt, until the next delivery or answer
	LastSuccess         time.Time
	LastError           string // what the last failed attempt was (a status or a class of failure), no content
	ConsecutiveFailures int
	QueueDepth          int
	QueueBytes          int64
	OldestAge           time.Duration
	Delivered           uint64
	Retries             uint64
	Quarantined         uint64 // events the service refused (460 to 463) or that could not be read: kept apart for the operator
	QuarantineEvicted   uint64 // quarantined events pushed out of the bounded folder
	QuarantineLost      uint64 // events that could not be kept in quarantine and were dropped
}

type state struct {
	mu sync.Mutex
	h  ServerHealth
}

// Sender runs one goroutine per Logging Service: events are delivered to every server, in order for each, at least once.
//
// Idempotence: the Logging Service assigns the logEventId (it answers it in the 201), so a client cannot send one. An event is posted again only when the
// process died before its delivery was recorded: the cursor is saved after 64 deliveries or a second, and at shutdown. A duplicate is the same JSON
// (same timestamp, callIdSIP and content) and is posted once more at most.
type Sender struct {
	sp   *Spool
	ts   []Target
	opt  SenderOptions
	st   []*state
	qseq atomic.Uint64
}

// NewSender checks that there is one target for each queue.
func NewSender(sp *Spool, ts []Target, o SenderOptions) (*Sender, error) {
	if len(ts) != len(sp.qs) {
		return nil, fmt.Errorf("i3 spool: %d targets for %d queues", len(ts), len(sp.qs))
	}
	if o.MinBackoff <= 0 {
		o.MinBackoff = time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = time.Minute
	}
	if o.MaxBackoff < o.MinBackoff {
		o.MaxBackoff = o.MinBackoff
	}
	if o.Rand == nil {
		o.Rand = rand.Float64
	}
	if o.ReloadEvery <= 0 {
		o.ReloadEvery = time.Second
	}
	if o.ProbeEvery <= 0 {
		o.ProbeEvery = time.Minute
	}
	s := &Sender{sp: sp, ts: ts, opt: o}
	for i, t := range ts {
		if t.Poster == nil {
			return nil, errors.New("i3 spool: a target has no poster")
		}
		s.st = append(s.st, &state{h: ServerHealth{Name: t.Name, Up: true}})
		_ = i
	}
	return s, nil
}

// Run sends until ctx ends, then saves the cursors and returns. Events not sent stay in the spool. Run it once.
func (s *Sender) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for i := range s.ts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serve(ctx, i)
		}()
	}
	wg.Wait()
	for _, q := range s.sp.qs {
		_ = q.flush()
	}
}

// Health is the state of every server now.
func (s *Sender) Health() []ServerHealth {
	out := make([]ServerHealth, len(s.st))
	now := s.sp.now()
	for i, st := range s.st {
		qs := s.sp.qs[i].state()
		st.mu.Lock()
		h := st.h
		st.mu.Unlock()
		h.QueueDepth, h.QueueBytes = qs.depth, qs.bytes
		if !qs.oldest.IsZero() {
			h.OldestAge = max(now.Sub(qs.oldest), 0)
		}
		out[i] = h
	}
	return out
}

func (s *Sender) update(i int, f func(*ServerHealth)) {
	st := s.st[i]
	st.mu.Lock()
	f(&st.h)
	st.mu.Unlock()
}

func (s *Sender) jitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.5 + 0.5*s.opt.Rand()))
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Sender) serve(ctx context.Context, i int) {
	q, target := s.sp.qs[i], s.ts[i]
	backoff := s.opt.MinBackoff
	idle := time.NewTimer(s.opt.ReloadEvery)
	defer idle.Stop()
	spoken := time.Now() // when the server was last sent to or asked
	for ctx.Err() == nil {
		it, ok := q.peek()
		if !ok {
			if p, can := target.Poster.(prober); can && time.Since(spoken) >= s.opt.ProbeEvery {
				s.probe(ctx, i, p)
				spoken = time.Now()
			}
			if !idle.Stop() {
				select {
				case <-idle.C:
				default:
				}
			}
			idle.Reset(s.opt.ReloadEvery)
			select {
			case <-q.notify:
			case <-idle.C:
			case <-ctx.Done():
			}
			continue
		}
		e, err := i3log.EventFromPayload(it.rec.Payload)
		if err != nil { // a record that does not read back as an event: it cannot be sent and never will be
			s.quarantine(i, it)
			q.ack(it)
			continue
		}
		res := target.Poster.Send(ctx, e)
		spoken = time.Now()
		switch res.Disposition {
		case i3log.Delivered:
			q.ack(it)
			backoff = s.opt.MinBackoff
			s.update(i, func(h *ServerHealth) {
				h.Up, h.LastSuccess, h.LastError, h.ConsecutiveFailures = true, s.sp.now(), "", 0
				h.Delivered++
			})
		case i3log.Quarantine:
			s.quarantine(i, it)
			q.ack(it)
			s.update(i, func(h *ServerHealth) { h.Up, h.LastError, h.ConsecutiveFailures = true, errText(res), 0 }) // the service answered
		default:
			if ctx.Err() != nil { // shutting down: the event stays in the spool
				return
			}
			s.update(i, func(h *ServerHealth) {
				h.Up, h.LastError = false, errText(res)
				h.ConsecutiveFailures++
				h.Retries++
			})
			if !sleep(ctx, max(s.jitter(backoff), res.RetryAfter)) {
				return
			}
			backoff = min(backoff*2, s.opt.MaxBackoff)
		}
	}
}

// probe asks an idle server whether it is there, so that one that is gone shows before there is something to send it. It changes only the server's health.
func (s *Sender) probe(ctx context.Context, i int, p prober) {
	_, err := p.Versions(ctx)
	if ctx.Err() != nil {
		return
	}
	s.update(i, func(h *ServerHealth) {
		if err != nil {
			h.Up, h.LastError = false, "no answer when asked for its versions"
			h.ConsecutiveFailures++
			return
		}
		h.Up, h.LastError, h.ConsecutiveFailures = true, "", 0
	})
}

// errText names what failed, from the fixed texts of the i3log package: they hold no event content and nothing the server wrote.
func errText(r i3log.Result) string {
	switch {
	case r.Err != nil:
		return r.Err.Error()
	case r.Status != 0:
		return fmt.Sprintf("status %d", r.Status)
	}
	return "failed"
}

// quarantine keeps the event apart in a bounded, private folder, and counts it. If it cannot be kept it is dropped and counted: the queue must move.
func (s *Sender) quarantine(i int, it item) {
	dir := filepath.Join(s.sp.root, quarantineDir)
	sub := filepath.Join(dir, filepath.Base(s.sp.qs[i].dir))
	err := ensureDir(dir)
	if err == nil {
		err = ensureDir(sub)
	}
	var evicted int
	if err == nil {
		evicted, err = s.keep(sub, it.rec)
	}
	s.update(i, func(h *ServerHealth) {
		h.QuarantineEvicted += uint64(evicted) //nolint:gosec // non-negative
		if err != nil {
			h.QuarantineLost++
			return
		}
		h.Quarantined++
	})
}

func (s *Sender) keep(dir string, r Record) (int, error) {
	var name string
	var f *os.File
	var err error
	for try := 0; try < 5; try++ { // a name that exists is not overwritten: take the next
		name = fmt.Sprintf("%020d-%06d.json", s.sp.now().UnixNano(), s.qseq.Add(1))
		if f, err = createFile(filepath.Join(dir, name), os.O_WRONLY); err == nil || !os.IsExist(err) {
			break
		}
	}
	if err != nil {
		return 0, err
	}
	_, err = f.Write(r.Payload)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(filepath.Join(dir, name))
		return 0, err
	}
	s.sp.quarBytes.Add(int64(len(r.Payload)))
	s.sp.extraBytes.Add(int64(len(r.Payload)))
	// bound the folder: the oldest go
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil //nolint:nilerr // the event is kept; the bound is applied at the next one
	}
	sort.Slice(ents, func(a, b int) bool { return ents[a].Name() < ents[b].Name() })
	var total int64
	sizes := make([]int64, len(ents))
	for k, e := range ents {
		if fi, err := e.Info(); err == nil {
			sizes[k] = fi.Size()
			total += fi.Size()
		}
	}
	evicted := 0
	for k := 0; k < len(ents)-1 && (len(ents)-k > s.sp.opt.QuarantineMax || total > s.sp.opt.QuarantineMaxBytes); k++ {
		if os.Remove(filepath.Join(dir, ents[k].Name())) == nil {
			evicted++
			s.sp.quarBytes.Add(-sizes[k])
			s.sp.extraBytes.Add(-sizes[k])
		}
		total -= sizes[k]
	}
	return evicted, nil
}
