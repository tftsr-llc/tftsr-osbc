// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Control is the interface the administration API uses: JSON over HTTP, to be served on a loopback address. Whether a call is an emergency call is read from
// its dialog, never from the request.
type Control struct {
	Svc *Service
	// Find makes the request for a call (Lookup, on the live service).
	Find func(callID string) (Request, error)
	// EndCopies takes away every copy of a call's media that a recording made (Subscriber.EndCopies), and says how many there were. Nil is none.
	EndCopies func(ctx context.Context, callID string, tags []string) (int, error)
	// Role is told whether the node is the standby of a pair (PUT /v1/role); nil on a node that is not one of a pair.
	Role *Role
	// after is time.After; a test sets it.
	after func(time.Duration) <-chan time.Time

	mu sync.Mutex
	// waiting is the requests to record that run, each with its call: an end by hand closes its channel (watchEnd).
	waiting map[chan struct{}]string
}

// StartLimit is the longest a request to record a call waits for the recording servers (one is tried after another).
const StartLimit = time.Duration(config.SIPRECStartBudgetSeconds) * time.Second

const maxControlBody = 8 << 10 // a Call-ID of 1024 bytes, each of which JSON may write as six

type startJSON struct {
	CallID string `json:"call_id"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// fail answers with the kind of the failure, which the client turns back into an error of its own.
func fail(w http.ResponseWriter, code int, kind, msg string) {
	writeJSON(w, code, map[string]string{"error": msg, "kind": kind})
}

// ServeHTTP serves POST and GET /v1/recordings and DELETE /v1/recordings/{call_id}.
func (c *Control) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/recordings":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, c.Svc.Active())
		case http.MethodPost:
			c.start(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			fail(w, http.StatusMethodNotAllowed, "method", "method not allowed")
		}
	case r.URL.Path == "/v1/role" && c.Role != nil:
		c.setRole(w, r)
	case strings.HasPrefix(r.URL.Path, "/v1/recordings/"):
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			fail(w, http.StatusMethodNotAllowed, "method", "method not allowed")
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/recordings/")
		if !callIDOK(id) {
			fail(w, http.StatusBadRequest, "invalid", "the Call-ID is not usable")
			return
		}
		// an administrator's end is kept: a call a rule marks is not recorded again while it stands
		c.Svc.Hold(id)
		c.endWaits(id) // before Stop: see dial
		err := c.Svc.Stop(r.Context(), id)
		n, cerr := c.endCopies(r.Context(), id)
		switch {
		case cerr != nil && (err == nil || errors.Is(err, ErrNotRecorded)):
			fail(w, http.StatusBadGateway, "end_failed", "siprec: whether the media relay still sends a copy is not known: "+cerr.Error())
		case errors.Is(err, ErrNotRecorded) && n == 0:
			fail(w, http.StatusNotFound, "not_recorded", err.Error())
		case err != nil && !errors.Is(err, ErrNotRecorded):
			fail(w, http.StatusBadGateway, "end_failed", err.Error()) // the recording is gone from the table; a server may not have answered the BYE
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	default:
		fail(w, http.StatusNotFound, "path", "not found")
	}
}

// endCopies ends the copies the table does not know: those of the node that was active before a takeover, and of an earlier run of this service.
func (c *Control) endCopies(ctx context.Context, callID string) (int, error) {
	if c.EndCopies == nil {
		return 0, nil
	}
	req, err := c.Find(callID)
	if errors.Is(err, ErrNoCall) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return c.EndCopies(ctx, callID, []string{req.FromTag, req.ToTag})
}

func (c *Control) start(w http.ResponseWriter, r *http.Request) {
	var in startJSON
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxControlBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			fail(w, http.StatusRequestEntityTooLarge, "invalid", "the request is too large")
			return
		}
		fail(w, http.StatusBadRequest, "invalid", "the request is not a JSON object with call_id")
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest, "invalid", "data after the request")
		return
	}
	// before the call is looked up: an end by hand at any time from here is seen
	ended, done := c.watchEnd(in.CallID)
	defer done()
	req, err := c.Find(in.CallID)
	switch {
	case errors.Is(err, ErrNoCall):
		fail(w, http.StatusNotFound, "no_call", err.Error())
		return
	case err != nil:
		fail(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	// the wait is bounded: the management service answers its caller within its own write limit
	ctx, cancel := context.WithTimeout(r.Context(), StartLimit)
	defer cancel()
	st, err := c.dial(ctx, req, ended)
	if errors.Is(err, errCannotTell) && !isClosed(ended) {
		st, err = c.lookAgain(ctx, in.CallID, ended, err)
	}
	switch {
	case errors.Is(err, ErrNoCall): // it ended while the request waited
		fail(w, http.StatusNotFound, "no_call", err.Error())
		return
	case errors.Is(err, ErrNotRecorded): // ended by hand while the request ran
		fail(w, http.StatusNotFound, "not_recorded", err.Error())
		return
	case errors.Is(err, ErrLimit):
		fail(w, http.StatusTooManyRequests, "limit", err.Error())
		return
	case nothingToRecord(err):
		fail(w, http.StatusConflict, "no_audio", err.Error())
		return
	case errors.Is(err, ErrPorts):
		fail(w, http.StatusTooManyRequests, "no_ports", err.Error())
		return
	case errors.Is(err, ErrMedia):
		fail(w, http.StatusBadGateway, "no_media", err.Error())
		return
	case errors.Is(err, ErrNoServer):
		fail(w, http.StatusBadGateway, "no_server", err.Error())
		return
	case err != nil:
		fail(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// watchEnd gives a channel that an end by hand of the call closes, until done is called.
func (c *Control) watchEnd(callID string) (ended <-chan struct{}, done func()) {
	ch := make(chan struct{})
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waiting == nil {
		c.waiting = map[chan struct{}]string{}
	}
	c.waiting[ch] = callID
	return ch, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.waiting, ch)
	}
}

// dial starts the recording, and keeps none when the call's recording was ended by hand meanwhile. An end that finds the recording in the table takes it off
// itself; one that came before it was there is made good here, for the recording this request made and no other.
func (c *Control) dial(ctx context.Context, req Request, ended <-chan struct{}) (Status, error) {
	if isClosed(ended) {
		return Status{}, ErrNotRecorded
	}
	st, made, err := c.Svc.start(ctx, req)
	if !isClosed(ended) {
		return st, err
	}
	if made != nil {
		_ = c.Svc.stop(req.CallID, made)
	}
	if err == nil {
		return Status{}, ErrNotRecorded
	}
	return Status{}, err
}

// lookAgain starts the recording once more, lookApart after a first look that could not tell audio from the packets counted before (Subscriber.hears). The wait is
// part of the request's time (StartLimit), and nothing is held while it lasts. A request that is given up, or an end by hand, leaves the first answer.
func (c *Control) lookAgain(ctx context.Context, callID string, ended <-chan struct{}, first error) (Status, error) {
	after := c.after
	if after == nil {
		after = time.After
	}
	select {
	case <-after(lookApart):
	case <-ended:
	case <-ctx.Done():
	}
	if isClosed(ended) || ctx.Err() != nil {
		return Status{}, first
	}
	req, err := c.Find(callID)
	if err != nil {
		return Status{}, err
	}
	return c.dial(ctx, req, ended)
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// endWaits tells the requests that are recording a call that its recording was ended by hand.
func (c *Control) endWaits(callID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for ch, id := range c.waiting {
		if id == callID {
			close(ch)
			delete(c.waiting, ch)
		}
	}
}

type roleJSON struct {
	Role string `json:"role"`
}

// setRole takes the word "standby" or "active" about this node.
func (c *Control) setRole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "PUT")
		fail(w, http.StatusMethodNotAllowed, "method", "method not allowed")
		return
	}
	var in roleJSON
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxControlBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || (in.Role != "standby" && in.Role != "active") {
		fail(w, http.StatusBadRequest, "invalid", "the request is not a JSON object with role standby or active")
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest, "invalid", "data after the request")
		return
	}
	c.Role.Set(in.Role == "standby")
	w.WriteHeader(http.StatusNoContent)
}
