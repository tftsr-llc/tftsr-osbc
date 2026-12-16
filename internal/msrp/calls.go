// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// ControlOptions are what the call interface of Control needs to know of the relay's own setup.
type ControlOptions struct {
	// Port is the port the relay listens on at each service address, which it advertises in the descriptions it writes. Zero turns the call interface off.
	Port int
	// Own are the addresses the relay serves; the addresses the signalling service says to advertise must be among them. None: not checked (it listens on
	// every address).
	Own []netip.Addr
	// MaxPendingPerSource is how many offers of one caller address may wait for their answer at once (default 8): an offer that is never answered holds a
	// session, and the interface has no other limit per caller.
	MaxPendingPerSource int
	// AnswerTimeout is how long an offer may wait for its answer before its session is ended (default 3 minutes, longer than a call rings).
	AnswerTimeout time.Duration
	// SecurePort is the port of the relay's TLS listener, advertised in the descriptions of a secure call. Zero: the relay takes no secure call.
	SecurePort int
	// CallerRoots are the authorities the caller's certificate must chain to on a secure call; TrunkRoots are the authorities of each trunk TLS context, by
	// the name the signalling service gives (X-Trunk-TLS). A secure call needs both: the caller's side and the trunk's are never verified by one authority.
	CallerRoots *x509.CertPool
	TrunkRoots  map[string]*x509.CertPool
	// CallerRevoked and TrunkRevoked check the certificates of those sides against their revocation lists; none for a side with no lists.
	CallerRevoked func([]*x509.Certificate) bool
	TrunkRevoked  map[string]func([]*x509.Certificate) bool
}

const (
	defaultPendingPerSource = 8
	defaultAnswerTimeout    = 3 * time.Minute
)

// Control is ControlWith with no options: the call interface is off.
func Control(r *Relay) http.Handler { return ControlWith(r, ControlOptions{}) }

// trunkTLSName is the shape of a TLS context's name (the configuration's own rule for names).
var trunkTLSName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

const (
	maxCallHeader = 700
	maxTrunkAddrs = 16
)

// call is what the relay keeps of an offer until the answer: what the answer to the caller is made of.
type call struct {
	src         netip.Addr
	timer       *time.Timer
	callerLocal string
	callerSetup string   // the role the answer to the caller states
	port        int      // the port the answer to the caller names: the plain one or the secure one
	types       []string // the types the offer to the trunk listed
}

// calls is the call interface (docs/MSRP.md): the signalling service hands the relay the session descriptions as they are and is handed back the ones to
// send on, so that the parsing, the checks and the rewriting are the relay's (a Go package that is tested and fuzzed), not the script's.
//
//	POST /v1/calls              the caller's offer (application/sdp) with the headers X-Caller-Source, X-Caller-Local, X-Trunk-Allow, X-Trunk-Local
//	                            -> 200, the offer for the trunk (application/sdp) and X-Session
//	                               (X-Reply-Format: hex: one line, "<session>:<the description's bytes in hexadecimal>", for a client that keeps the first line only)
//	POST /v1/calls/{id}/answer  (the identifier of either leg) the trunk's answer -> 200, the answer for the caller. A refusal ends the session.
//
// Any other status is a refusal: 400 the headers, 415 the type, 422 an SDP the relay does not carry, 503 a full relay or no port, 404 and 409 the answer.
type calls struct {
	r    *Relay
	opt  ControlOptions
	mu   sync.Mutex
	open map[string]call // by session, until the answer
	// ansMu serialises the answers: two replies of a trunk to one INVITE come in two workers at once, and the second must find what the first made
	ansMu    sync.Mutex
	answered map[string]string // the description given to the caller, for a while after the answer
}

// answeredFor is how long the answer given is kept for a second reply of the trunk.
const answeredFor = 30 * time.Second

// pendingOf counts the offers of a source that wait for their answer.
func (c *calls) pendingOf(src netip.Addr) int {
	n := 0
	for _, v := range c.open {
		if v.src == src {
			n++
		}
	}
	return n
}

// store keeps an offer until its answer, and ends its session if none comes. It says false when the source has too many waiting.
func (c *calls) store(id string, v call) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pendingOf(v.src) >= orDefaultInt(c.opt.MaxPendingPerSource, defaultPendingPerSource) {
		return false
	}
	v.timer = time.AfterFunc(orDefaultDuration(c.opt.AnswerTimeout, defaultAnswerTimeout), func() {
		if _, ok := c.take(id); ok {
			if s := c.r.Lookup(id); s != nil {
				s.Close()
			}
		}
	})
	c.open[id] = v
	return true
}

func orDefaultInt(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

func orDefaultDuration(v, d time.Duration) time.Duration {
	if v == 0 {
		return d
	}
	return v
}

func (c *calls) take(id string) (call, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.open[id]
	if ok {
		v.timer.Stop()
		delete(c.open, id)
	}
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

// fileOK says whether what a description says of a file may cross: nothing where no files do, and a type and a size the relay would take.
func (c *calls) fileOK(d SDP) bool {
	if d.Direction == "" && len(d.File) == 0 {
		return true
	}
	if len(c.r.cfg.FileTypes) == 0 {
		return false
	}
	mt, size := d.fileOf()
	return (mt == "" || slices.Contains(c.r.cfg.FileTypes, mt) || slices.Contains(c.r.cfg.ContentTypes, mt)) && size <= c.r.cfg.MaxFile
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

func sdpReply(w http.ResponseWriter, oneLine bool, session, doc string) {
	if session != "" {
		w.Header().Set("X-Session", session)
	}
	if oneLine {
		// the signalling service's HTTP client keeps the first line of a reply: the description is the bytes in hexadecimal, after the call's identifier
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		if session != "" {
			_, _ = io.WriteString(w, session+":")
		}
		_, _ = io.WriteString(w, hex.EncodeToString([]byte(doc)))
		return
	}
	w.Header().Set("Content-Type", "application/sdp")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, doc)
}

// replyFormat reads X-Reply-Format: absent is the description as it is, "hex" is one line. Anything else is not a format.
func replyFormat(req *http.Request) (oneLine, ok bool) {
	switch v := req.Header.Values("X-Reply-Format"); {
	case len(v) == 0:
		return false, true
	case len(v) == 1 && v[0] == "hex":
		return true, true
	}
	return false, false
}

func (c *calls) offer(w http.ResponseWriter, req *http.Request) {
	fail := func(code int) { http.Error(w, http.StatusText(code), code) }
	if c.opt.Port == 0 {
		fail(http.StatusServiceUnavailable)
		return
	}
	oneLine, fmtOK := replyFormat(req)
	if !fmtOK {
		fail(http.StatusBadRequest)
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
	trunkTLS, ok5 := "", true
	switch v := req.Header.Values("X-Trunk-TLS"); {
	case len(v) == 1:
		trunkTLS = v[0]
		ok5 = trunkTLSName.MatchString(trunkTLS)
	case len(v) > 1:
		ok5 = false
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
	if len(c.opt.Own) > 0 && (!slices.Contains(c.opt.Own, callerLocal) || !slices.Contains(c.opt.Own, trunkLocal)) {
		ok2 = false // an address the relay does not serve would be advertised to the peer
	}
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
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
	// the call is wholly secure or wholly plain, as the caller offered it and the trunk is set: nothing is turned from one into the other
	port, trunkRoots := c.opt.Port, c.opt.TrunkRoots[trunkTLS]
	if d.Secure {
		port = c.opt.SecurePort
		if port == 0 || c.opt.CallerRoots == nil || trunkRoots == nil {
			fail(http.StatusUnprocessableEntity)
			return
		}
	} else if trunkTLS != "" {
		fail(http.StatusUnprocessableEntity)
		return
	}
	carried := append(slices.Clone(c.r.cfg.ContentTypes), c.r.cfg.FileTypes...)
	types := d.Types
	if len(types) == 0 {
		types = carried
	}
	if types = intersect(types, carried); len(types) == 0 {
		fail(http.StatusUnprocessableEntity) // nothing the caller sends is a type the relay carries
		return
	}
	if !c.fileOK(d) {
		fail(http.StatusUnprocessableEntity)
		return
	}
	// the role: a caller that connects (active, or actpass, which the relay answers as it wishes) is accepted; a passive one is connected to
	callerAccept, callerSetup := true, "passive"
	if d.Setup == "passive" {
		callerAccept, callerSetup = false, "active"
	}
	// the caller's path is the To-Path of what goes to it, whichever side connects (only a leg the relay connects out on is dialled to it)
	a := LegSpec{Local: URI{Secure: d.Secure, Host: callerLocal.String(), Port: port}, Accept: callerAccept, Peer: d.Path, Allow: []netip.Prefix{hostPrefix(src.Unmap())}}
	b := LegSpec{Local: URI{Secure: d.Secure, Host: trunkLocal.String(), Port: port}, Accept: true, Allow: allow}
	if d.Secure {
		a.Roots, b.Roots = c.opt.CallerRoots, trunkRoots
		a.Revoked, b.Revoked = c.opt.CallerRevoked, c.opt.TrunkRevoked[trunkTLS]
	}
	s, err := c.r.Open(a, b) //nolint:contextcheck // a dial outlives the request: the relay ends it in Close
	switch {
	case errors.Is(err, ErrBusy):
		fail(http.StatusServiceUnavailable)
		return
	case err != nil:
		fail(http.StatusUnprocessableEntity)
		return
	}
	if !c.store(s.ID(), call{src: src, callerLocal: callerLocal.String(), callerSetup: callerSetup, types: types, port: port}) {
		s.Close()
		fail(http.StatusServiceUnavailable)
		return
	}
	sdpReply(w, oneLine, s.ID(), d.Render(trunkLocal.String(), port, s.Local(1), "passive", types))
}

func (c *calls) answer(w http.ResponseWriter, req *http.Request) {
	fail := func(code int) { http.Error(w, http.StatusText(code), code) }
	oneLine, fmtOK := replyFormat(req)
	if !fmtOK {
		fail(http.StatusBadRequest)
		return
	}
	s := c.r.Lookup(req.PathValue("id")) // the identifier of either leg
	if s == nil {
		fail(http.StatusNotFound)
		return
	}
	id := s.ID()
	c.ansMu.Lock()
	defer c.ansMu.Unlock()
	c.mu.Lock()
	again, done := c.answered[id]
	c.mu.Unlock()
	if done { // the first answer stands
		sdpReply(w, oneLine, "", again)
		return
	}
	v, pending := c.take(id)
	if !pending {
		fail(http.StatusConflict)
		return
	}
	doc, ok := readSDP(w, req)
	if !ok {
		s.Close() // whatever is wrong with the answer, the call does not go on
		return
	}
	d, err := ParseSDP(doc)
	// the relay offered passive: the trunk connects, so its role must be active, and a type it accepts must be one that was offered
	if err != nil || d.Setup != "active" || !c.fileOK(d) {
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
	if err := s.SetPeer(1, d.Path); err != nil { //nolint:contextcheck // a dial outlives the request: the relay ends it in Close
		s.Close()
		fail(http.StatusUnprocessableEntity)
		return
	}
	out := d.Render(v.callerLocal, v.port, s.Local(0), v.callerSetup, types)
	c.mu.Lock()
	c.answered[id] = out
	c.mu.Unlock()
	time.AfterFunc(answeredFor, func() {
		c.mu.Lock()
		delete(c.answered, id)
		c.mu.Unlock()
	})
	sdpReply(w, oneLine, "", out)
}

// end is POST /v1/calls/{id}/end: the end of a call, by the identifier of either leg. The signalling service's client only gets and posts, so this is its
// DELETE. A call that is not known is ended already (204): the end is said on every path a call can end by, and more than once.
func (c *calls) end(w http.ResponseWriter, req *http.Request) {
	if s := c.r.Lookup(req.PathValue("id")); s != nil {
		c.mu.Lock()
		delete(c.answered, s.ID())
		c.mu.Unlock()
		c.take(s.ID()) // an offer that waited for its answer does not count against its source any more
		s.Close()
	}
	w.WriteHeader(http.StatusNoContent)
}
