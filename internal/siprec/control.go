// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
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
	st, err := c.Svc.Start(ctx, req)
	switch {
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
