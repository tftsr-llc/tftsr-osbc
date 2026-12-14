// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/lost"
)

// The API of the sidecar (docs/LOST.md). The SIP request's body is the request's body, as it is; the rest are header fields. The reply is a short text:
// trunk=NAME or reason=WORD, and nothing else.
const (
	maxRequestBody = 128 << 10 // what internal/lost reads
	maxHeaderBytes = 16 << 10
	maxLoggedID    = 256

	readHeaderTimeout = time.Second
	readTimeout       = 2 * time.Second
	writeTimeout      = 5 * time.Second // longer than a query may take
	idleTimeout       = 2 * time.Second // an idle connection costs a place under the cap

	// the most call log lines: a burst, and then this many a second
	logBurst, logPerSecond = 200, 100
	// the status port has its own connections: whoever holds them open takes none from routing
	statusConns = 16
)

// the outcomes of a request that was never routed; the others are lost.Reason's names. "overload" is both.
const (
	outBadRequest = "bad-request"
	outTooLarge   = "too-large"
	outInternal   = "internal"
)

// latencyBounds are the upper bounds of the histogram, in seconds.
var latencyBounds = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 1.5, 2}

type routeFunc func(context.Context, lost.Query) (trunk string, reason lost.Reason)

type api struct {
	now         func() time.Time
	route       routeFunc
	unavailable func() int
	servers     int    // the LoST servers configured (set by main; the metrics say it so that "all unavailable" can be told)
	service     string // asked for when a call carries no service URN
	slots       chan struct{}
	log         *log.Logger

	mu         sync.Mutex
	tokens     float64 // of the call log
	filled     time.Time
	suppressed uint64 // lines not written, and not yet said
	dropped    uint64 // all of them, for the metrics
	outcomes   map[string]uint64
	buckets    []uint64 // one per bound, and one above them all
	count      uint64
	seconds    float64
}

func newAPI(route routeFunc, unavailable func() int, service string, maxRequests int, logs io.Writer) *api {
	a := &api{now: time.Now, tokens: logBurst, route: route, unavailable: unavailable, service: service, slots: make(chan struct{}, maxRequests), log: log.New(logs, "osbc-lost: ", 0),
		outcomes: map[string]uint64{}, buckets: make([]uint64, len(latencyBounds)+1)}
	for r := lost.ReasonRouted; r <= lost.ReasonOverload; r++ { // every series is there from the start
		a.outcomes[r.String()] = 0
	}
	a.outcomes[outBadRequest], a.outcomes[outTooLarge], a.outcomes[outInternal] = 0, 0, 0
	return a
}

func (a *api) handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /v1/route", a.serveRoute)
	return m
}

// status serves health and counters, on a port that any local user may ask.
func (a *api) status() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	m.HandleFunc("GET /metrics", a.serveMetrics)
	return m
}

func (a *api) server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: readHeaderTimeout, ReadTimeout: readTimeout, WriteTimeout: writeTimeout, IdleTimeout: idleTimeout,
		MaxHeaderBytes: maxHeaderBytes, ErrorLog: log.New(io.Discard, "", 0)} // net/http's messages can quote what a client sent
}

func (a *api) serveRoute(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	finish := func(status int, outcome, reply string) {
		a.observe(outcome, time.Since(start))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}
	refuse := func(status int, outcome string) { finish(status, outcome, "reason="+outcome) }
	defer func() {
		if recover() != nil { // the value is dropped: it could hold the location
			refuse(http.StatusInternalServerError, outInternal)
		}
	}()
	if r.ContentLength > maxRequestBody {
		refuse(http.StatusRequestEntityTooLarge, outTooLarge)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		if tooLarge := new(http.MaxBytesError); errors.As(err, &tooLarge) {
			refuse(http.StatusRequestEntityTooLarge, outTooLarge)
			return
		}
		refuse(http.StatusBadRequest, outBadRequest)
		return
	}
	for _, h := range []string{"Content-Type", "Lost-Service", "Lost-Geolocation-Routing", "Lost-Content-Id", "Lost-Call-Id", "Lost-Incident-Id", "Lost-Sip-Call-Id"} {
		if len(r.Header.Values(h)) > 1 {
			refuse(http.StatusBadRequest, outBadRequest)
			return
		}
	}
	// the slot is taken once the request is here: a client that is slow to send holds none (connections and read time are bounded)
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		refuse(http.StatusServiceUnavailable, lost.ReasonOverload.String())
		return
	}
	q := lost.Query{
		Service: r.Header.Get("Lost-Service"), CallID: r.Header.Get("Lost-Call-Id"), IncidentTrackingID: r.Header.Get("Lost-Incident-Id"),
		SIPCallID: r.Header.Get("Lost-Sip-Call-Id"),
		Message: lost.Message{
			Geolocation: r.Header.Values("Lost-Geolocation"), GeolocationRouting: r.Header.Get("Lost-Geolocation-Routing"),
			ContentType: r.Header.Get("Content-Type"), ContentID: r.Header.Get("Lost-Content-Id"), Body: body,
		},
	}
	if q.Service == "" {
		q.Service = a.service
	}
	trunk, reason := a.route(r.Context(), q)
	reply, logged := "reason="+reason.String(), ""
	if reason == lost.ReasonRouted {
		reply, logged = "trunk="+trunk, " trunk="+trunk
	}
	// the call's SIP Call-ID, the outcome and the trunk: never anything of the location
	id := r.Header.Get("Lost-Sip-Call-Id")
	id = strings.ToValidUTF8(id[:min(len(id), maxLoggedID)], "?")
	if ok, missed := a.mayLog(); ok {
		if missed > 0 {
			a.log.Printf("%d call log lines suppressed", missed)
		}
		a.log.Printf("call=%q outcome=%s%s ms=%d", id, reason, logged, time.Since(start).Milliseconds())
	}
	finish(http.StatusOK, reason.String(), reply)
}

// mayLog takes a line of the call log's allowance; missed is how many were refused since the last one that was written.
func (a *api) mayLog() (ok bool, missed uint64) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.filled.IsZero() {
		a.tokens = min(logBurst, a.tokens+max(0, now.Sub(a.filled).Seconds())*logPerSecond)
	}
	a.filled = now
	if a.tokens < 1 {
		a.suppressed++
		a.dropped++
		return false, 0
	}
	a.tokens--
	missed, a.suppressed = a.suppressed, 0
	return true, missed
}

func (a *api) observe(outcome string, took time.Duration) {
	s := took.Seconds()
	i := 0
	for i < len(latencyBounds) && s > latencyBounds[i] {
		i++
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.outcomes[outcome]++
	a.buckets[i]++
	a.count++
	a.seconds += s
}

// serveMetrics writes the counters in the Prometheus text format. They hold outcomes and times, and nothing of any call.
func (a *api) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder
	a.mu.Lock()
	b.WriteString("# TYPE osbc_lost_requests_total counter\n")
	names := make([]string, 0, len(a.outcomes))
	for n := range a.outcomes {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		fmt.Fprintf(&b, "osbc_lost_requests_total{outcome=%q} %d\n", n, a.outcomes[n])
	}
	b.WriteString("# TYPE osbc_lost_request_duration_seconds histogram\n")
	var total uint64
	for i, le := range latencyBounds {
		total += a.buckets[i]
		fmt.Fprintf(&b, "osbc_lost_request_duration_seconds_bucket{le=\"%g\"} %d\n", le, total)
	}
	fmt.Fprintf(&b, "osbc_lost_request_duration_seconds_bucket{le=\"+Inf\"} %d\nosbc_lost_request_duration_seconds_sum %g\nosbc_lost_request_duration_seconds_count %d\n",
		a.count, a.seconds, a.count)
	fmt.Fprintf(&b, "# TYPE osbc_lost_log_lines_suppressed_total counter\nosbc_lost_log_lines_suppressed_total %d\n", a.dropped)
	a.mu.Unlock()
	fmt.Fprintf(&b, "# TYPE osbc_lost_servers gauge\nosbc_lost_servers %d\n", a.servers)
	fmt.Fprintf(&b, "# TYPE osbc_lost_servers_unavailable gauge\nosbc_lost_servers_unavailable %d\n", a.unavailable())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = io.WriteString(w, b.String())
}

// capped is a listener with at most cap(slots) connections open: further ones wait in the kernel's queue.
type capped struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	close func()
}

func newCapped(l net.Listener, n int) *capped {
	done := make(chan struct{})
	return &capped{Listener: l, slots: make(chan struct{}, n), done: done, close: sync.OnceFunc(func() { close(done) })}
}

func (l *capped) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	var released atomic.Bool
	return &cappedConn{Conn: c, release: func() {
		if released.CompareAndSwap(false, true) {
			<-l.slots
		}
	}}, nil
}

func (l *capped) Close() error {
	l.close()
	return l.Listener.Close()
}

type cappedConn struct {
	net.Conn
	release func()
}

func (c *cappedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}
