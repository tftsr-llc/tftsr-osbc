// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

// Defaults and bounds.
const (
	DefaultIntake        = 4096
	DefaultIntakeBytes   = 32 << 20
	DefaultSubmitWait    = 2 * time.Millisecond
	DefaultFreeReserve   = 128 << 20
	DefaultQuarantineMax = 1000
	DefaultQuarantineMB  = 16
	maxSegmentBytes      = 8 << 20 // the most a segment file is read to: a smaller spool_max_mb later must not make an old one look damaged
	newSegmentCap        = 1 << 20 // the largest segment made by default: a rewrite under the lock reads and syncs one at most
	maintainEvery        = 30 * time.Second
	budgetEvery          = 2 * time.Second
	batchMax             = 256
	quarantineDir        = "quarantine"
)

// Options configures a Spool.
type Options struct {
	Dir      string   // the spool directory: private (0700), made when missing
	Servers  []string // one per Logging Service, in the order of the configuration: the identity of a queue is a digest of this text
	MaxBytes int64    // spool_max_mb: the cap on all queues together; the free-space cap below applies as well
	MaxAge   time.Duration

	// SegmentBytes is the size at which a queue starts a new segment file (the unit of eviction): MaxBytes/(16 queues), at most 8 MiB.
	SegmentBytes int64
	// FreeReserve is the free space of the file system that is never used: the spool is capped at the lesser of MaxBytes and what it already holds
	// plus the free space minus this (128 MiB).
	FreeReserve int64
	// IntakeMaxBytes bounds the events waiting in memory (32 MiB); SIP and media events may take half of it, the rest is kept for the others.
	IntakeMaxBytes int64
	IntakeSize     int           // the bounded memory queue (4096 events)
	SubmitWait     time.Duration // how long Submit waits for room in it (2 ms)

	QuarantineMax      int   // files kept in a server's quarantine folder (1000)
	QuarantineMaxBytes int64 // and bytes (16 MiB)

	Free     func(dir string) (uint64, error) // free space; tests; the default is statfs
	Now      func() time.Time                 // tests
	SyncHook func()                           // tests: called before each fsync of a batch, to simulate a stuck disk
}

func (o *Options) hook() {
	if o.SyncHook != nil {
		o.SyncHook()
	}
}

// FromConfig is the spool of an i3_logging section under dir.
func FromConfig(dir string, l config.I3Logging) Options {
	o := Options{Dir: dir, MaxBytes: int64(l.SpoolMB()) << 20, MaxAge: l.MaxAge()}
	for _, s := range l.Servers {
		o.Servers = append(o.Servers, s.URL)
	}
	return o
}

func (o *Options) defaults() error {
	if o.Dir == "" || len(o.Servers) == 0 || len(o.Servers) > config.MaxI3LogServers || o.MaxBytes <= 0 || o.MaxAge <= 0 {
		return errors.New("i3 spool: a directory, one to four servers, a size and an age are needed")
	}
	seen := map[string]bool{}
	for _, n := range o.Servers {
		if seen[n] {
			return errors.New("i3 spool: a server is listed twice")
		}
		seen[n] = true
	}
	if o.SegmentBytes <= 0 {
		o.SegmentBytes = min(o.MaxBytes/16, newSegmentCap)
	}
	if o.SegmentBytes < 256 {
		o.SegmentBytes = 256
	}
	if o.FreeReserve < 0 || o.IntakeSize < 0 || o.SubmitWait < 0 {
		return errors.New("i3 spool: negative option")
	}
	if o.FreeReserve == 0 {
		o.FreeReserve = DefaultFreeReserve
	}
	if o.IntakeSize == 0 {
		o.IntakeSize = DefaultIntake
	}
	if o.SubmitWait == 0 {
		o.SubmitWait = DefaultSubmitWait
	}
	if o.IntakeMaxBytes <= 0 {
		o.IntakeMaxBytes = DefaultIntakeBytes
	}
	if o.QuarantineMax <= 0 {
		o.QuarantineMax = DefaultQuarantineMax
	}
	if o.QuarantineMaxBytes <= 0 {
		o.QuarantineMaxBytes = DefaultQuarantineMB << 20
	}
	if o.Free == nil {
		o.Free = freeBytes
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return nil
}

// Reason is why an event was dropped.
type Reason uint8

// The reasons.
const (
	ReasonOverflow Reason = iota + 1 // the spool is at its cap (spool_max_mb or the free-space floor)
	ReasonExpired                    // past max_age_hours
	ReasonIntake                     // the memory intake was full: the writer or the disk is behind
	ReasonCorrupt                    // a record that a crash or damage made unreadable
	ReasonWrite                      // the disk refused the write
)

func (r Reason) String() string {
	switch r {
	case ReasonOverflow:
		return "overflow"
	case ReasonExpired:
		return "expired"
	case ReasonIntake:
		return "intake_full"
	case ReasonCorrupt:
		return "corrupt"
	case ReasonWrite:
		return "write_error"
	}
	return "unknown"
}

type counters struct {
	mu       sync.Mutex
	n        map[Reason]map[i3log.Type]uint64
	overflow bool
	critical bool
	lastDrop time.Time
	now      func() time.Time
}

func (c *counters) add(r Reason, t i3log.Type, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[Reason]map[i3log.Type]uint64{}
	}
	if c.n[r] == nil {
		c.n[r] = map[i3log.Type]uint64{}
	}
	c.n[r][t] += uint64(n) //nolint:gosec // positive
	c.lastDrop = c.now()
	if r == ReasonOverflow || r == ReasonIntake || r == ReasonWrite {
		c.overflow = true
		if classOf(t) == classOther {
			c.critical = true
		}
	}
}

// Stats is the state of the spool, for metrics and the alarm status file.
type Stats struct {
	Queues []QueueStats
	// Drops counts the events lost, by reason and type. It only grows (until the process restarts).
	Drops map[Reason]map[i3log.Type]uint64
	// Overflow: an event was dropped because the spool or its intake was full: a warning alarm.
	Overflow bool
	// LostCritical: an event that is not a SIP message or a media event was dropped for that: a critical alarm.
	LostCritical    bool
	LastDrop        time.Time
	Budget          int64 // the cap in force: the lesser of spool_max_mb and what the free space allows
	Used            int64
	Intake          int // events waiting in memory
	IntakeBytes     int64
	QuarantineBytes int64
	Orphans         []string
}

// QueueStats is one Logging Service's queue.
type QueueStats struct {
	Server    string // the identity given in Options.Servers
	Depth     int
	Bytes     int64
	OldestAge time.Duration // of the event at the head; 0 when empty
}

// Spool is the durable queue of LogEvents, one queue per Logging Service.
type Spool struct {
	opt  Options
	root string
	qs   []*queue
	cnt  *counters

	hi, lo  chan *i3log.Event // the events to keep, and the SIP and media events that are shed first: a flood of the second never fills the first
	inBytes atomic.Int64
	loBytes atomic.Int64
	stop    chan struct{}
	done    chan struct{}
	gate    sync.RWMutex // Submit holds it for reading while it sends; Close takes it to close the door, so no event is accepted after the writer's last drain
	closed  bool
	once    sync.Once
	err     error

	extraBytes atomic.Int64 // quarantine and the folders of removed servers: on disk, counted against the cap
	quarBytes  atomic.Int64
	orphans    []string
	orphanMu   sync.Mutex

	budgetMu sync.Mutex
	budget   int64
	budgetAt time.Time
}

// Open makes or recovers the spool: every segment is checked, a torn last record is dropped and the records before it are kept.
func Open(o Options) (*Spool, error) {
	if err := o.defaults(); err != nil {
		return nil, err
	}
	s := &Spool{opt: o, root: filepath.Clean(o.Dir), hi: make(chan *i3log.Event, o.IntakeSize), lo: make(chan *i3log.Event, o.IntakeSize), stop: make(chan struct{}), done: make(chan struct{})}
	s.cnt = &counters{now: o.Now}
	if err := ensureDir(s.root); err != nil {
		return nil, fmt.Errorf("i3 spool: %s: %w", s.root, err)
	}
	for _, name := range o.Servers {
		sum := sha256.Sum256([]byte(name))
		q, err := openQueue(s, filepath.Join(s.root, "srv-"+hex.EncodeToString(sum[:6])), name, o.SegmentBytes)
		if err != nil {
			for _, c := range s.qs {
				_ = c.close()
			}
			return nil, err
		}
		s.qs = append(s.qs, q)
	}
	s.findOrphans()
	s.sweep(s.now())
	s.refreshBudget(true)
	go s.run()
	return s, nil
}

func (s *Spool) now() time.Time { return s.opt.Now() }

func (s *Spool) queue(i int) *queue { return s.qs[i] }

// Submit hands the event to every queue and returns at once. It never waits for the disk or a server: when the intake is full it waits at most
// SubmitWait, then drops the event, counts it and returns false. SIP-message and media events have their own queue and half of the byte budget, so a
// flood of them never takes the place of a call, location, LoST or route event.
func (s *Spool) Submit(e *i3log.Event) bool {
	if e == nil {
		return false
	}
	s.gate.RLock()
	defer s.gate.RUnlock()
	if s.closed {
		return false
	}
	size := int64(e.Size())
	ch, limit, counter := s.hi, s.opt.IntakeMaxBytes, &s.inBytes
	low := classOf(e.Type()) != classOther
	if low {
		ch, limit = s.lo, s.opt.IntakeMaxBytes/2
		counter = &s.loBytes
	}
	if counter.Add(size) > limit {
		counter.Add(-size)
		s.cnt.add(ReasonIntake, e.Type(), 1)
		return false
	}
	if low {
		s.inBytes.Add(size)
	}
	select {
	case ch <- e:
		return true
	default:
	}
	t := time.NewTimer(s.opt.SubmitWait)
	defer t.Stop()
	select {
	case ch <- e:
		return true
	case <-t.C:
		s.release(e)
		s.cnt.add(ReasonIntake, e.Type(), 1)
		return false
	}
}

// release gives back the bytes an event held in the intake.
func (s *Spool) release(e *i3log.Event) {
	size := int64(e.Size())
	if classOf(e.Type()) != classOther {
		s.loBytes.Add(-size)
	}
	s.inBytes.Add(-size)
}

func (s *Spool) run() {
	defer close(s.done)
	tick := time.NewTicker(maintainEvery)
	defer tick.Stop()
	for {
		select { // the events to keep first
		case e := <-s.hi:
			s.batch(e)
			continue
		default:
		}
		select {
		case e := <-s.hi:
			s.batch(e)
		case e := <-s.lo:
			s.batch(e)
		case <-tick.C:
			s.maintain()
		case <-s.stop:
			for {
				select {
				case e := <-s.hi:
					s.batch(e)
				case e := <-s.lo:
					s.batch(e)
				default:
					return
				}
			}
		}
	}
}

// batch writes the event and what else is waiting, then one fsync for each queue.
func (s *Spool) batch(first *i3log.Event) {
	evs := []*i3log.Event{first}
	for _, ch := range []chan *i3log.Event{s.hi, s.lo} { // the events to keep first
		for len(evs) < batchMax {
			select {
			case e := <-ch:
				evs = append(evs, e)
				continue
			default:
			}
			break
		}
	}
	for _, e := range evs {
		s.release(e)
	}
	s.refreshBudget(false)
	now := s.now()
	for _, e := range evs {
		p, err := e.Payload()
		if err != nil {
			s.cnt.add(ReasonCorrupt, typeUnknown, 1)
			continue
		}
		r := Record{Type: e.Type(), Enqueued: now, Payload: p}
		for _, q := range s.qs {
			_ = q.appendRaw(r) // a refusal is counted by the queue
		}
	}
	for _, q := range s.qs {
		_ = q.sync()
	}
}

func (s *Spool) maintain() {
	now := s.now()
	for _, q := range s.qs {
		q.mu.Lock()
		q.expire(now)
		q.mu.Unlock()
		_ = q.flush()
	}
	s.sweep(now)
}

// refreshBudget sets each queue's share of the cap: the lesser of spool_max_mb and what is held plus the free space less the reserve.
func (s *Spool) refreshBudget(force bool) {
	s.budgetMu.Lock()
	defer s.budgetMu.Unlock()
	if !force && time.Since(s.budgetAt) < budgetEvery {
		return
	}
	s.budgetAt = time.Now()
	var used int64
	for _, q := range s.qs {
		used += q.used()
	}
	used += s.extraBytes.Load()
	eff := s.opt.MaxBytes
	if free, err := s.opt.Free(s.root); err == nil {
		if avail := int64(min(free, 1<<62)) - s.opt.FreeReserve + used; avail < eff { //nolint:gosec // bounded
			eff = avail
		}
	}
	eff = max(eff, 0)
	s.budget = eff
	for _, q := range s.qs {
		q.setBudget(eff / int64(len(s.qs)))
	}
}

// Stats returns the state of the spool.
func (s *Spool) Stats() Stats {
	st := Stats{Intake: len(s.hi) + len(s.lo), IntakeBytes: s.inBytes.Load(), QuarantineBytes: s.quarBytes.Load()}
	s.orphanMu.Lock()
	st.Orphans = append([]string(nil), s.orphans...)
	s.orphanMu.Unlock()
	now := s.now()
	for i, q := range s.qs {
		qs := q.state()
		o := QueueStats{Server: s.opt.Servers[i], Depth: qs.depth, Bytes: qs.bytes}
		if !qs.oldest.IsZero() {
			o.OldestAge = max(now.Sub(qs.oldest), 0)
		}
		st.Queues = append(st.Queues, o)
		st.Used += qs.bytes
	}
	st.Used += s.extraBytes.Load()
	s.budgetMu.Lock()
	st.Budget = s.budget
	s.budgetMu.Unlock()
	s.cnt.mu.Lock()
	st.Overflow, st.LostCritical, st.LastDrop = s.cnt.overflow, s.cnt.critical, s.cnt.lastDrop
	for r, m := range s.cnt.n {
		if st.Drops == nil {
			st.Drops = map[Reason]map[i3log.Type]uint64{}
		}
		st.Drops[r] = map[i3log.Type]uint64{}
		for t, n := range m {
			st.Drops[r][t] = n
		}
	}
	s.cnt.mu.Unlock()
	return st
}

// Close writes what is in the intake, syncs and saves the cursors. Events not yet sent stay in the spool for the next start. It is safe to call
// twice.
func (s *Spool) Close() error {
	s.once.Do(func() {
		s.gate.Lock() // waits for the Submits in progress; later ones are refused
		s.closed = true
		s.gate.Unlock()
		close(s.stop)
		<-s.done // the writer drains both queues before it returns
		for _, q := range s.qs {
			if err := q.close(); err != nil && s.err == nil {
				s.err = err
			}
		}
	})
	return s.err
}
