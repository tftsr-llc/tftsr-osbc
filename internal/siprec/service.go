// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Request asks for the recording of one call. It comes from the administration API (nothing a peer sends can make one).
type Request struct {
	CallID  string `json:"call_id"`
	FromTag string `json:"from_tag"`
	ToTag   string `json:"to_tag"`
	// Caller and Callee are the URIs of the two parties.
	Caller string `json:"caller"`
	Callee string `json:"callee"`
	// NENACall and Incident are the NENA identifiers of the call, when it has them.
	NENACall string `json:"nena_call,omitempty"`
	Incident string `json:"incident,omitempty"`
	// Emergency marks an emergency call: it is recorded past the limit, and a failure to record never refuses it.
	Emergency bool `json:"emergency,omitempty"`
}

// Status is the state of one call's recording.
type Status struct {
	CallID    string    `json:"call_id"`
	Recording bool      `json:"recording"`
	Servers   []string  `json:"servers"`
	Since     time.Time `json:"since"`
	Emergency bool      `json:"emergency,omitempty"`
}

// ErrLimit is returned when the most recordings of calls that are not emergency calls stand.
var ErrLimit = errors.New("siprec: the limit of recordings is reached")

// ErrNotRecorded is returned for a call that is not being recorded.
var ErrNotRecorded = errors.New("siprec: the call is not being recorded")

// Service keeps the recordings that are standing, one for each call.
type Service struct {
	Group Group
	// Max is the most recordings of calls that are not emergency calls (0: no limit).
	Max int

	mu    sync.Mutex
	recs  map[string]*entry
	stats Stats
}

// Stats are the counters of the service since it started.
type Stats struct {
	// Started is the recordings that stand or stood; Refused is the calls that were not recorded and were refused (not emergency calls); Unrecorded is the
	// emergency calls that went on with no recording (fail open); Ended is the recordings that were ended; Active is the calls held now.
	Started    int64 `json:"started"`
	Refused    int64 `json:"refused"`
	Unrecorded int64 `json:"unrecorded"`
	Ended      int64 `json:"ended"`
	Active     int   `json:"active"`
}

// Stats gives the counters.
func (s *Service) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Active = len(s.recs)
	return st
}

type entry struct {
	status Status
	recs   []Recording
	ready  chan struct{} // closed when the dial has finished
}

const maxField = 256

func fieldOK(v string) bool {
	if v == "" || len(v) > maxField {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// Start records the call. A call already recorded is not recorded again (the answer is the standing one).
func (s *Service) Start(ctx context.Context, r Request) (Status, error) {
	for _, v := range []string{r.CallID, r.FromTag, r.ToTag, r.Caller} {
		if !fieldOK(v) {
			return Status{}, errors.New("siprec: the request has an empty or unusable field")
		}
	}
	if r.Callee != "" && !fieldOK(r.Callee) {
		return Status{}, errors.New("siprec: the callee is unusable")
	}
	s.mu.Lock()
	if s.recs == nil {
		s.recs = map[string]*entry{}
	}
	if e, ok := s.recs[r.CallID]; ok {
		s.mu.Unlock()
		<-e.ready
		return e.status, nil
	}
	if !r.Emergency && s.Max > 0 {
		n := 0
		for _, e := range s.recs {
			if !e.status.Emergency {
				n++
			}
		}
		if n >= s.Max {
			s.mu.Unlock()
			return Status{}, fmt.Errorf("%w: %d recordings stand", ErrLimit, s.Max)
		}
	}
	e := &entry{ready: make(chan struct{}), status: Status{CallID: r.CallID, Since: time.Now().UTC(), Emergency: r.Emergency}}
	s.recs[r.CallID] = e
	s.mu.Unlock()

	callee := r.Callee
	if callee == "" {
		callee = "sip:unknown@invalid"
	}
	sess := Session{ID: uuid(), CallID: r.CallID, FromTag: r.FromTag, ToTag: r.ToTag, Start: e.status.Since, NENACall: r.NENACall, Incident: r.Incident,
		Participants: []Participant{{ID: "p1", AOR: r.Caller}, {ID: "p2", AOR: callee}},
		Streams:      []Stream{{ID: "s1", Label: "1", Sender: "p1"}, {ID: "s2", Label: "2", Sender: "p2"}}}
	recs, err := s.Group.Start(ctx, sess, r.Emergency)
	s.mu.Lock()
	if err != nil {
		delete(s.recs, r.CallID)
		s.stats.Refused++
		s.mu.Unlock()
		close(e.ready)
		return Status{}, err
	}
	e.recs = recs
	e.status.Recording = len(recs) > 0
	if e.status.Recording {
		s.stats.Started++
	} else {
		s.stats.Unrecorded++
	}
	for _, rc := range recs {
		e.status.Servers = append(e.status.Servers, rc.Server())
	}
	st := e.status
	s.mu.Unlock()
	close(e.ready)
	return st, nil
}

// Stop ends the recording of a call.
func (s *Service) Stop(_ context.Context, callID string) error {
	s.mu.Lock()
	e, ok := s.recs[callID]
	if ok {
		delete(s.recs, callID)
		s.stats.Ended++
	}
	s.mu.Unlock()
	if !ok {
		return ErrNotRecorded
	}
	<-e.ready
	return EndAll(e.recs)
}

// CallEnded releases the recording of a call that has ended. It is harmless for a call that is not recorded.
func (s *Service) CallEnded(callID string) { _ = s.Stop(context.Background(), callID) }

// Active lists the recordings that stand, by call id.
func (s *Service) Active() []Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Status, 0, len(s.recs))
	for _, e := range s.recs {
		select {
		case <-e.ready:
			out = append(out, e.status)
		default:
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CallID < out[j].CallID })
	return out
}
