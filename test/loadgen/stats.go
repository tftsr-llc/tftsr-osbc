// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"maps"
	"sync"
	"time"
)

// stats collects what the calls report. The audio is added once a stream is closed, so no packet touches the lock.
type stats struct {
	mu      sync.Mutex
	r       Report
	setup   []time.Duration
	current int
}

func (s *stats) add(f func(*Report)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.r)
}

func (s *stats) unexpected(what string) {
	s.add(func(r *Report) {
		if r.Unexpected == nil {
			r.Unexpected = map[string]int{}
		}
		r.Unexpected[what]++
	})
}

func (s *stats) unexpectedCount(what string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.r.Unexpected[what]
}

func (s *stats) retransmitted() { s.add(func(r *Report) { r.Retransmissions++ }) }

func (s *stats) answered(setup time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.r.Answered++
	s.setup = append(s.setup, setup)
	s.current++
	s.r.PeakConcurrent = max(s.r.PeakConcurrent, s.current)
}

func (s *stats) ended() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current--
}

// media adds a closed stream; expected says that audio should have arrived on it.
func (s *stats) media(m streamStats, expected bool) {
	s.add(func(r *Report) {
		r.RTP.Sent += m.sent
		r.RTP.Received += m.received
		r.RTP.Foreign += m.foreign
		r.RTP.Duplicates += m.duplicates
		r.RTP.SendErrors += m.sendErrors
		if expected && m.received == 0 {
			r.SilentStreams++
		}
	})
}

func (s *stats) report() *Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.r
	r.FailuresByStatus, r.Unexpected = maps.Clone(r.FailuresByStatus), maps.Clone(r.Unexpected)
	if r.FailuresByStatus == nil {
		r.FailuresByStatus = map[string]int{}
	}
	if r.Unexpected == nil {
		r.Unexpected = map[string]int{}
	}
	r.Setup = percentiles(s.setup)
	if r.RTP.Sent > r.RTP.Received {
		r.RTP.LostPercent = 100 * float64(r.RTP.Sent-r.RTP.Received) / float64(r.RTP.Sent)
	}
	return &r
}
