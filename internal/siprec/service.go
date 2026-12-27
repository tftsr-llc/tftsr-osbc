// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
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
	// DialogEmergency is whether the dialog itself says it is an emergency call (the NENA identifiers, or the script's own mark), as opposed to the To header
	// alone, which the caller writes. A recording that nobody asked for by hand is judged by this.
	DialogEmergency bool `json:"dialog_emergency,omitempty"`
}

// Status is the state of one call's recording.
type Status struct {
	CallID    string    `json:"call_id"`
	Recording bool      `json:"recording"`
	Servers   []string  `json:"servers"`
	Since     time.Time `json:"since"`
	Emergency bool      `json:"emergency,omitempty"`
	// UnheardCodec is the codec the call uses when no recording server took it (Service.CheckHeard): the recording stands, and may have no sound.
	UnheardCodec string `json:"unheard_codec,omitempty"`

	why error // of an emergency call that goes on with no recording: why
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
	// Ports bounds the media ports recording takes. Nil is no bound.
	Ports *PortBudget
	// Logf writes to the journal what is no alarm by itself. Nil writes nothing.
	Logf func(format string, args ...any)

	mu    sync.Mutex
	recs  map[string]*entry
	held  map[string]bool // calls whose recording an administrator ended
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
	// NotRecorded is the calls that are up and to be recorded, and are not: every try so far failed, or the recording lost its audio (Watcher.NotRecorded); NotRecordedEmergency is how many of them
	// are emergency calls.
	NotRecorded          int `json:"not_recorded"`
	NotRecordedEmergency int `json:"not_recorded_emergency"`
	// Unheard is the recordings that stand of calls that use a codec no recording server took (Service.CheckHeard).
	Unheard          int `json:"unheard"`
	UnheardEmergency int `json:"unheard_emergency"`
	// Ports is the media ports that recording holds and PortsMax the most it may; PortsFull says that it may take no more now.
	Ports     int  `json:"ports"`
	PortsMax  int  `json:"ports_max"`
	PortsFull bool `json:"ports_full"`
	// PortsUnknown says that the ports in use cannot be counted: a quarter of them is then not kept free for calls.
	PortsUnknown bool `json:"ports_unknown"`
}

// Stats gives the counters.
func (s *Service) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Active = len(s.recs)
	st.Ports, st.PortsMax, st.PortsFull = s.Ports.Held(), s.Ports.Max(), s.Ports.Room(true) != nil
	st.PortsUnknown = s.Ports.Unknown()
	for _, e := range s.recs {
		if e.status.UnheardCodec != "" {
			st.Unheard++
			if e.status.Emergency {
				st.UnheardEmergency++
			}
		}
	}
	return st
}

type entry struct {
	req    Request
	status Status
	recs   []Recording
	ready  chan struct{} // closed when the dial has finished
	err    error         // of a dial that failed, for those who joined it
	gone   chan struct{} // closed when the entry leaves the table
}

// lostSignaller is a recording that can say its server ended the session.
type lostSignaller interface{ Lost() <-chan struct{} }

const maxField = 1024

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
	st, _, err := s.start(ctx, r)
	return st, err
}

// start is Start, and gives the entry it made in the table: nil when it made none, or joined one that was there.
func (s *Service) start(ctx context.Context, r Request) (Status, *entry, error) {
	var bad error
	if !callIDOK(r.CallID) {
		bad = errors.New("siprec: the Call-ID is empty, too long or has characters it cannot")
	}
	for _, v := range []string{r.CallID, r.FromTag, r.ToTag, r.Caller} {
		if !fieldOK(v) {
			bad = errors.New("siprec: the request has an empty or unusable field")
		}
	}
	if r.Callee != "" && !fieldOK(r.Callee) {
		bad = errors.New("siprec: the callee is unusable")
	}
	if bad != nil {
		if r.Emergency && callIDOK(r.CallID) {
			// an emergency call is not held up by what the recording cannot carry: it goes on, and the alarm says it has none
			s.unrecorded(r.CallID, bad)
			return Status{CallID: r.CallID, Since: time.Now().UTC(), Emergency: true}, nil, nil
		}
		return Status{}, nil, bad
	}
	s.mu.Lock()
	if s.recs == nil {
		s.recs = map[string]*entry{}
	}
	if e, ok := s.recs[r.CallID]; ok {
		select {
		case <-e.ready:
			if !e.status.Recording {
				// a call that went on with no recording is dialled again: the servers may have come back
				delete(s.recs, r.CallID)
				close(e.gone)
				break
			}
			st := e.status
			s.mu.Unlock()
			return st, nil, nil
		default:
			s.mu.Unlock()
			<-e.ready
			s.mu.Lock()
			st, err := e.status, e.err
			s.mu.Unlock()
			// the dial that was joined failed: so did this request
			if r.Emergency && goesOn(err) {
				s.unrecorded(r.CallID, err)
				st.why = err // st is a copy: the creator was an ordinary call, whose status says nothing of it
				return st, nil, nil
			}
			if err != nil {
				return Status{}, nil, err
			}
			return st, nil, nil
		}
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
			return Status{}, nil, fmt.Errorf("%w: %d recordings stand", ErrLimit, s.Max)
		}
	}
	e := &entry{req: r, ready: make(chan struct{}), gone: make(chan struct{}), status: Status{CallID: r.CallID, Since: time.Now().UTC(), Emergency: r.Emergency}}
	s.recs[r.CallID] = e
	s.mu.Unlock()

	callee := r.Callee
	if callee == "" {
		callee = "sip:unknown@invalid"
	}
	sess := Session{ID: uuid(), CallID: r.CallID, FromTag: r.FromTag, ToTag: r.ToTag, Start: e.status.Since, NENACall: r.NENACall, Incident: r.Incident,
		Participants: []Participant{{ID: "p1", AOR: r.Caller}, {ID: "p2", AOR: callee}},
		Streams:      []Stream{{ID: "s1", Label: "1", Sender: "p1"}, {ID: "s2", Label: "2", Sender: "p2"}}}
	var recs []Recording
	err := s.Ports.Room(r.Emergency)
	if err == nil {
		recs, err = s.Group.start(ctx, sess)
	}
	if r.Emergency && goesOn(err) {
		// an emergency call is never held up by the recording (fail open)
		s.Group.unrecorded(r.CallID, err)
		e.status.why, err = err, nil
	}
	s.mu.Lock()
	if err != nil {
		if s.recs[r.CallID] == e { // not the entry of a newer request for the same call
			delete(s.recs, r.CallID)
			close(e.gone)
		}
		if !nothingToRecord(err) {
			s.stats.Refused++
		}
		e.err = err
		s.mu.Unlock()
		close(e.ready)
		return Status{}, e, err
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
	for _, rc := range recs {
		if ls, ok := rc.(lostSignaller); ok {
			go s.watch(e, rc, ls.Lost())
		}
	}
	return st, e, nil
}

// unrecorded counts an emergency call that goes on with no recording, and has the alarm say why.
func (s *Service) unrecorded(callID string, why error) {
	s.mu.Lock()
	s.stats.Unrecorded++
	s.mu.Unlock()
	s.Group.unrecorded(callID, why)
}

// watch notes that a recording server ended its session: the recording is no longer one, and an alarm says so.
func (s *Service) watch(e *entry, rc Recording, lost <-chan struct{}) {
	select {
	case <-lost:
	case <-e.gone:
		return
	}
	s.mu.Lock()
	if s.recs[e.status.CallID] != e {
		s.mu.Unlock()
		return
	}
	if !slices.Contains(e.recs, rc) {
		s.mu.Unlock()
		return // its copy was broken, and it was taken away for that
	}
	none := s.without(e, rc)
	callID, emergency := e.status.CallID, e.status.Emergency
	s.mu.Unlock()
	if none && s.Group.Alarm != nil && emergency {
		s.Group.Alarm(fmt.Sprintf("emergency call %s is no longer recorded: the recording server %s ended the session", callID, rc.Server()))
	}
}

// without takes one recording off an entry, and says whether none is left: the call is then counted as one that is not recorded. The caller holds s.mu.
func (s *Service) without(e *entry, rc Recording) bool {
	e.recs = slices.DeleteFunc(slices.Clone(e.recs), func(x Recording) bool { return x == rc })
	e.status.Servers = []string{}
	for _, x := range e.recs {
		e.status.Servers = append(e.status.Servers, x.Server())
	}
	if len(e.recs) > 0 {
		return false
	}
	e.status.Recording, e.status.UnheardCodec = false, ""
	if e.status.Emergency {
		s.stats.Unrecorded++
	} else {
		s.stats.Refused++
	}
	return true
}

// Stop ends the recording of a call.
func (s *Service) Stop(_ context.Context, callID string) error {
	return s.stop(callID, nil)
}

// stop ends the recording of a call; with an entry, only when that one is still the call's.
func (s *Service) stop(callID string, only *entry) error {
	s.mu.Lock()
	e, ok := s.recs[callID]
	ok = ok && (only == nil || e == only)
	if ok {
		delete(s.recs, callID)
		close(e.gone)
		s.stats.Ended++
	}
	s.mu.Unlock()
	if !ok {
		return ErrNotRecorded
	}
	<-e.ready
	s.mu.Lock()
	recs := append([]Recording(nil), e.recs...)
	s.mu.Unlock()
	return EndAll(recs)
}

// Sweep ends the recording of every call that the signalling service no longer holds (alive says ErrNoCall for it). A call whose state cannot be asked keeps its
// recording: the helper being down must not end recordings.
func (s *Service) Sweep(ctx context.Context, alive func(ctx context.Context, callID string) error) {
	for _, st := range s.Active() {
		if ctx.Err() != nil {
			return
		}
		if err := alive(ctx, st.CallID); errors.Is(err, ErrNoCall) {
			_ = s.Stop(ctx, st.CallID)
		}
	}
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

// has says whether a call is recorded, or its recording is being started.
func (s *Service) has(callID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recs[callID] != nil
}

// Hold remembers that an administrator ended the recording of a call: the watcher does not start it again while the call stands (until Release).
func (s *Service) Hold(callID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held == nil {
		s.held = map[string]bool{}
	}
	if len(s.held) < 100000 {
		s.held[callID] = true
	}
}

// Held says whether an administrator ended the recording of the call.
func (s *Service) Held(callID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.held[callID]
}

// Release forgets the hold of a call that is gone.
func (s *Service) Release(callID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.held, callID)
}

// ReleaseUnlisted forgets the holds of the calls that are not in the set: those calls are gone.
func (s *Service) ReleaseUnlisted(listed map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.held {
		if !listed[id] {
			delete(s.held, id)
		}
	}
}
