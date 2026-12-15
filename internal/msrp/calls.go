// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// ControlOptions are what the call interface of Control needs to know of the relay's own setup.
type ControlOptions struct {
	// Port is the port the relay listens on at each service address, which it advertises in the descriptions it writes. Zero turns the call interface off.
	Port int
}

// Control is ControlWith with no options: the call interface is off.
func Control(r *Relay) http.Handler { return ControlWith(r, ControlOptions{}) }

const (
	maxCallHeader = 512
	maxTrunkAddrs = 16
)

// call is what the relay keeps of an offer until the answer: what the answer to the caller is made of.
type call struct {
	caller      SDP
	callerLocal string
	callerSetup string   // the role the answer to the caller states
	types       []string // the types the offer to the trunk listed
}

// calls is the call interface (docs/MSRP.md): the signalling service hands the relay the session descriptions as they are and is handed back the ones to
// send on, so that the parsing, the checks and the rewriting are the relay's (a Go package that is tested and fuzzed), not the script's.
//
//	POST /v1/calls              the caller's offer (application/sdp) with the headers X-Caller-Source, X-Caller-Local, X-Trunk-Allow, X-Trunk-Local
//	                            -> 200, the offer for the trunk (application/sdp) and X-Session
//	POST /v1/calls/{id}/answer  the trunk's answer -> 200, the answer for the caller. A refusal ends the session.
//
// Any other status is a refusal: 400 the headers, 415 the type, 422 an SDP the relay does not carry, 503 a full relay or no port, 404 and 409 the answer.
type calls struct {
	r    *Relay
	opt  ControlOptions
	mu   sync.Mutex
	open map[string]call
}

func (c *calls) store(id string, v call) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.open { // a session that ended (idle, the relay's own end) leaves nothing behind
		if c.r.Lookup(k) == nil {
			delete(c.open, k)
		}
	}
	c.open[id] = v
}

func (c *calls) take(id string) (call, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.open[id]
	delete(c.open, id)
	return v, ok
}

func singleHeader(req *http.Request, name string) (string, bool) {
	v := req.Header.Values(name)
	if len(v) != 1 || v[0] == "" || len(v[0]) > maxCallHeader {
		return "", false
	}
	return strings.TrimSpace(v[0]), true
}

// plainAddr reads one unicast address in its plain form.
func plainAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() {
		return a, false
	}
	return a, true
}

func hostPrefix(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// intersect is the types of a that b has, in the order of a.
func intersect(a, b []string) []string {
	var out []string
	for _, t := range a {
		if slices.Contains(b, t) && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func readSDP(w http.ResponseWriter, req *http.Request) (string, bool) {
	if mt, _, _ := strings.Cut(req.Header.Get("Content-Type"), ";"); strings.TrimSpace(strings.ToLower(mt)) != "application/sdp" {
		http.Error(w, http.StatusText(http.StatusUnsupportedMediaType), http.StatusUnsupportedMediaType)
		return "", false
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxSDPBytes+1))
	if err != nil || len(b) > maxSDPBytes {
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return "", false
	}
	return string(b), true
}

func sdpReply(w http.ResponseWriter, session, doc string) {
	w.Header().Set("Content-Type", "application/sdp")
	if session != "" {
		w.Header().Set("X-Session", session)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, doc)
}

func (c *calls) offer(w http.ResponseWriter, req *http.Request) {
	fail := func(code int) { http.Error(w, http.StatusText(code), code) }
	if c.opt.Port == 0 {
		fail(http.StatusServiceUnavailable)
		return
	}
	var src, callerLocal, trunkLocal netip.Addr
	var ok1, ok2, ok3, ok4 bool
	var h string
	if h, ok1 = singleHeader(req, "X-Caller-Source"); ok1 {
		src, ok1 = plainAddr(h)
	}
	if h, ok2 = singleHeader(req, "X-Caller-Local"); ok2 {
		callerLocal, ok2 = plainAddr(h)
	}
	if h, ok3 = singleHeader(req, "X-Trunk-Local"); ok3 {
		trunkLocal, ok3 = plainAddr(h)
	}
	var allow []netip.Prefix
	if h, ok4 = singleHeader(req, "X-Trunk-Allow"); ok4 {
		parts := strings.Split(h, ",")
		if ok4 = len(parts) <= maxTrunkAddrs; ok4 {
			for _, p := range parts {
				a, good := plainAddr(p)
				if !good {
					ok4 = false
					break
				}
				allow = append(allow, hostPrefix(a))
			}
		}
	}
	if !ok1 || !ok2 || !ok3 || !ok4 {
		fail(http.StatusBadRequest)
		return
	}
	doc, ok := readSDP(w, req)
	if !ok {
		return
	}
	d, err := ParseSDP(doc)
	if err != nil {
		fail(http.StatusUnprocessableEntity)
		return
	}
	types := d.Types
	if len(types) == 0 {
		types = c.r.cfg.ContentTypes
	}
	if types = intersect(types, c.r.cfg.ContentTypes); len(types) == 0 {
		fail(http.StatusUnprocessableEntity) // nothing the caller sends is a type the relay carries
		return
	}
	// the role: a caller that connects (active, or actpass, which the relay answers as it wishes) is accepted; a passive one is connected to
	callerAccept, callerSetup := true, "passive"
	if d.Setup == "passive" {
		callerAccept, callerSetup = false, "active"
	}
	a := LegSpec{Local: URI{Host: callerLocal.String(), Port: c.opt.Port}, Accept: callerAccept, Allow: []netip.Prefix{hostPrefix(src.Unmap())}}
	if !callerAccept {
		a.Peer = d.Path
	}
	b := LegSpec{Local: URI{Host: trunkLocal.String(), Port: c.opt.Port}, Accept: true, Allow: allow}
	s, err := c.r.Open(a, b)
	switch {
	case errors.Is(err, ErrBusy):
		fail(http.StatusServiceUnavailable)
		return
	case err != nil:
		fail(http.StatusUnprocessableEntity)
		return
	}
	c.store(s.ID(), call{caller: d, callerLocal: callerLocal.String(), callerSetup: callerSetup, types: types})
	sdpReply(w, s.ID(), d.Render(trunkLocal.String(), c.opt.Port, s.Local(1), "passive", types))
}

func (c *calls) answer(w http.ResponseWriter, req *http.Request) {
	fail := func(code int) { http.Error(w, http.StatusText(code), code) }
	id := req.PathValue("id")
	s := c.r.Lookup(id)
	if s == nil || s.ID() != id {
		fail(http.StatusNotFound)
		return
	}
	doc, ok := readSDP(w, req)
	if !ok {
		return
	}
	v, pending := c.take(id)
	if !pending {
		fail(http.StatusConflict)
		return
	}
	d, err := ParseSDP(doc)
	// the relay offered passive: the trunk connects, so its role must be active, and a type it accepts must be one that was offered
	if err != nil || d.Setup != "active" {
		s.Close()
		fail(http.StatusUnprocessableEntity)
		return
	}
	types := v.types
	if len(d.Types) > 0 {
		types = intersect(d.Types, v.types)
	}
	if len(types) == 0 {
		s.Close()
		fail(http.StatusUnprocessableEntity)
		return
	}
	if err := s.SetPeer(1, d.Path); err != nil {
		s.Close()
		fail(http.StatusUnprocessableEntity)
		return
	}
	sdpReply(w, "", d.Render(v.callerLocal, c.opt.Port, s.Local(0), v.callerSetup, types))
}
