// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// Control is the interface the administration API uses: JSON over HTTP, to be served on a loopback address. Whether a call is an emergency call is read from
// its dialog, never from the request.
type Control struct {
	Svc *Service
	// Find makes the request for a call (Lookup, on the live service).
	Find func(callID string) (Request, error)
}

const maxControlBody = 4 << 10

type startJSON struct {
	CallID string `json:"call_id"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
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
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case strings.HasPrefix(r.URL.Path, "/v1/recordings/"):
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			fail(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/recordings/")
		if !callIDOK(id) {
			fail(w, http.StatusBadRequest, "the Call-ID is not usable")
			return
		}
		if err := c.Svc.Stop(r.Context(), id); err != nil {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		fail(w, http.StatusNotFound, "not found")
	}
}

func (c *Control) start(w http.ResponseWriter, r *http.Request) {
	var in startJSON
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxControlBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			fail(w, http.StatusRequestEntityTooLarge, "the request is too large")
			return
		}
		fail(w, http.StatusBadRequest, "the request is not a JSON object with call_id")
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest, "data after the request")
		return
	}
	req, err := c.Find(in.CallID)
	switch {
	case errors.Is(err, ErrNoCall):
		fail(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	st, err := c.Svc.Start(r.Context(), req)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}
