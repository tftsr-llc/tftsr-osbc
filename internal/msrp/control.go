// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// ErrPeerSet is returned by SetPeer for a leg that has its peer already.
var ErrPeerSet = errors.New("msrp: the leg has its peer")

// ErrNoSession is returned for a session that is not held.
var ErrNoSession = errors.New("msrp: no such session")

const maxControlBody = 16 << 10

type legJSON struct {
	LocalHost string   `json:"local_host"`
	LocalPort int      `json:"local_port"`
	Secure    bool     `json:"secure"`
	Accept    bool     `json:"accept"`
	Peer      string   `json:"peer"`
	Allow     []string `json:"allow"`
}

type openJSON struct {
	A legJSON `json:"a"`
	B legJSON `json:"b"`
}

func (j legJSON) spec() (LegSpec, error) {
	sp := LegSpec{Local: URI{Secure: j.Secure, Host: j.LocalHost, Port: j.LocalPort}, Accept: j.Accept}
	if !validHost(j.LocalHost) {
		return sp, ErrMalformed
	}
	if j.Peer != "" {
		p, err := ParsePath(j.Peer)
		if err != nil {
			return sp, err
		}
		sp.Peer = p
	}
	for _, c := range j.Allow {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return sp, ErrMalformed
		}
		sp.Allow = append(sp.Allow, p)
	}
	return sp, nil
}

// ControlWith is the interface the signalling service uses to make and end sessions: JSON over HTTP, to be served on a loopback address that only that
// service can reach. Paths are the a=path values of the SDP: the relay's own for each leg (in the answer), the peer's for each leg (in the offer
// or the answer).
//
//	POST   /v1/sessions                   open a session (two legs) -> 201 {id, a:{path}, b:{path}}
//	POST   /v1/sessions/{id}/legs/{0|1}/peer   {"peer": "<path>"}  the path of the peer, when it was not known at open -> 204
//	DELETE /v1/sessions/{id}              end the session (again is fine) -> 204
//	GET    /v1/stats                      the counters
func ControlWith(r *Relay, opt ControlOptions) http.Handler {
	mux := http.NewServeMux()
	cl := &calls{r: r, opt: opt, open: map[string]call{}, answered: map[string]string{}}
	mux.HandleFunc("POST /v1/calls", cl.offer)
	mux.HandleFunc("POST /v1/calls/{id}/answer", cl.answer)
	mux.HandleFunc("POST /v1/calls/{id}/end", cl.end)
	fail := func(w http.ResponseWriter, code int) { http.Error(w, http.StatusText(code), code) }
	readJSON := func(w http.ResponseWriter, req *http.Request, v any) bool {
		if mt, _, _ := strings.Cut(req.Header.Get("Content-Type"), ";"); strings.TrimSpace(strings.ToLower(mt)) != "application/json" {
			fail(w, http.StatusUnsupportedMediaType)
			return false
		}
		req.Body = http.MaxBytesReader(w, req.Body, maxControlBody)
		dec := json.NewDecoder(req.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				fail(w, http.StatusRequestEntityTooLarge)
			} else {
				fail(w, http.StatusBadRequest)
			}
			return false
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			fail(w, http.StatusBadRequest)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /v1/sessions", func(w http.ResponseWriter, req *http.Request) {
		var in openJSON
		if !readJSON(w, req, &in) {
			return
		}
		a, errA := in.A.spec()
		b, errB := in.B.spec()
		if errA != nil || errB != nil || len(a.Allow) == 0 || len(b.Allow) == 0 {
			fail(w, http.StatusBadRequest)
			return
		}
		s, err := r.Open(a, b) //nolint:contextcheck // a dial outlives the request: the relay ends it in Close
		switch {
		case errors.Is(err, ErrBusy):
			fail(w, http.StatusServiceUnavailable)
			return
		case err != nil:
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		type legOut struct {
			Path string `json:"path"`
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(struct {
			ID string `json:"id"`
			A  legOut `json:"a"`
			B  legOut `json:"b"`
		}{s.ID(), legOut{s.Local(0).String()}, legOut{s.Local(1).String()}})
	})
	mux.HandleFunc("POST /v1/sessions/{id}/legs/{leg}/peer", func(w http.ResponseWriter, req *http.Request) {
		leg, err := strconv.Atoi(req.PathValue("leg"))
		s := r.Lookup(req.PathValue("id"))
		if err != nil || (leg != 0 && leg != 1) || s == nil {
			fail(w, http.StatusNotFound)
			return
		}
		var in struct {
			Peer string `json:"peer"`
		}
		if !readJSON(w, req, &in) {
			return
		}
		p, err := ParsePath(in.Peer)
		if err != nil {
			fail(w, http.StatusBadRequest)
			return
		}
		switch err := s.SetPeer(leg, p); { //nolint:contextcheck // a dial outlives the request: the relay ends it in Close
		case errors.Is(err, ErrPeerSet):
			fail(w, http.StatusConflict)
		case errors.Is(err, ErrNoSession):
			fail(w, http.StatusNotFound)
		case err != nil:
			fail(w, http.StatusUnprocessableEntity)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	mux.HandleFunc("DELETE /v1/sessions/{id}", func(w http.ResponseWriter, req *http.Request) {
		if s := r.Lookup(req.PathValue("id")); s != nil {
			s.Close()
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Stats())
	})
	return mux
}

// ID is the handle of the session: the identifier of its first leg.
func (s *Session) ID() string { return s.legs[0].local.Session }

// Lookup finds a session by its handle (the identifier of either leg), or nil.
func (r *Relay) Lookup(id string) *Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessions[id]
}
