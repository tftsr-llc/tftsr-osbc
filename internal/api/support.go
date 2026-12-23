// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/metricshist"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

// Stream is a response of a file: it is copied as it is read, whatever its size.
type Stream struct {
	ContentType string
	Filename    string
	Size        int64
	Body        io.ReadCloser
}

const (
	streamPiece = 256 << 10
	// streamRate is bytes a second: a large file must not take the network of the calls. slowestRate is for one that takes its time: others wait for it.
	streamRate  = 10 << 20
	slowestRate = 64 << 10
)

// send writes the file. Each piece has a time of its own to be taken, so that a slow line can take a large file, and one that stands still cannot hold it for ever.
func (st Stream) send(w http.ResponseWriter) {
	w.Header().Set("Content-Type", st.ContentType)
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size, 10))
	if safeFilename.MatchString(st.Filename) {
		w.Header().Set("Content-Disposition", `attachment; filename="`+st.Filename+`"`)
	}
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	start := time.Now()
	end := start.Add(writeTimeout + time.Duration(st.Size)*time.Second/slowestRate)
	for sent := int64(0); ; {
		next := time.Now().Add(writeTimeout)
		if next.After(end) {
			next = end
		}
		_ = rc.SetWriteDeadline(next)
		n, err := io.CopyN(w, st.Body, streamPiece)
		if err != nil {
			return // the end; or the reader is gone, and the length says that something is missing
		}
		sent += n
		time.Sleep(time.Until(start.Add(time.Duration(sent) * time.Second / streamRate)))
	}
}

// SupportState is what the page of the support bundle shows.
type SupportState struct {
	// Host is the name of this node: a bundle is of the node that made it, and a pair needs one of each.
	Host string `json:"host"`
	// NodeID is which node of a pair this is (0: it is in none), and Peer the address of the other one.
	NodeID int            `json:"node_id,omitempty"`
	Peer   string         `json:"peer,omitempty"`
	Status support.Status `json:"status"`
	// TestKey says that this is a development or test build: anybody can open its bundles.
	TestKey bool `json:"test_key,omitempty"`
	// Contents is what a bundle holds, NeverIn what none does.
	Contents []support.Part `json:"contents"`
	NeverIn  []string       `json:"never_in"`
	MaxHours int            `json:"max_hours"`
}

// SupportRequest asks for a bundle. Without a time it is of the last two hours.
type SupportRequest struct {
	From     *time.Time `json:"from,omitempty"`
	To       *time.Time `json:"to,omitempty"`
	CallID   string     `json:"call_id,omitempty"`
	What     string     `json:"what,omitempty"`
	When     string     `json:"when,omitempty"`
	Expected string     `json:"expected,omitempty"`
}

// SupportAsked says that the helper has the request.
type SupportAsked struct {
	ID string `json:"id"`
}

func (s *Server) supportRoutes() []Route {
	perm := auth.PermSupport
	return []Route{
		{Method: http.MethodGet, Path: "/v1/support/bundle", OperationID: "support.get", Summary: "The encrypted support bundle of this node: its state, and what a bundle holds",
			Auth: AuthPermission, Permission: perm, Response: SupportState{}, Handler: s.supportGet},
		{Method: http.MethodPost, Path: "/v1/support/bundle", OperationID: "support.make", Summary: "Make an encrypted support bundle of this node (from, to: at most 7 days, default the last 2 hours; call_id; what, when, expected: your own words). It holds telephone numbers and locations of callers, and only the support of the maker can open it. It takes the place of the one before; 409 while one is made",
			Auth: AuthPermission, Permission: perm, Request: SupportRequest{}, Response: SupportAsked{}, Audited: true, Handler: s.supportMake},
		{Method: http.MethodDelete, Path: "/v1/support/bundle", OperationID: "support.delete", Summary: "Delete the support bundle (it goes by itself after 24 hours)",
			Auth: AuthPermission, Permission: perm, Response: SupportAsked{}, Audited: true, Handler: s.supportDelete},
		{Method: http.MethodGet, Path: "/v1/support/bundle/download", OperationID: "support.download", Summary: "The finished bundle as a file; every download is an audit record with the SHA-256 of the file",
			Auth: AuthPermission, Permission: perm, Response: Stream{ContentType: "application/octet-stream"}, Audited: true, Handler: s.supportDownload},
	}
}

func (s *Server) supportClient() (*support.Client, error) {
	if s.deps.Support == nil {
		return nil, errf(http.StatusNotFound, "not_available", "this SBC has no helper for support bundles")
	}
	return s.deps.Support, nil
}

func (s *Server) supportGet(*Call) (any, error) {
	b, err := s.supportClient()
	if err != nil {
		return nil, err
	}
	st, err := b.Status()
	if err != nil {
		s.deps.Logf("api: %v", err)
		return nil, errf(http.StatusInternalServerError, "failed", "what the helper said cannot be read")
	}
	host, _ := os.Hostname()
	out := SupportState{Host: host, Status: st, Contents: support.Contents(), NeverIn: support.NeverIn(), MaxHours: int(support.MaxWindow / time.Hour)}
	if k, err := support.Key(); err != nil || k.Test() {
		out.TestKey = true
	}
	if s.deps.HAInfo != nil {
		if in := s.deps.HAInfo(); in.Configured {
			out.NodeID, out.Peer = in.NodeID, in.PeerAddress
		}
	}
	return out, nil
}

func (s *Server) supportMake(c *Call) (any, error) {
	b, err := s.supportClient()
	if err != nil {
		return nil, err
	}
	in := c.Body.(*SupportRequest)
	r := support.Request{Action: support.ActionMake, By: c.P.Name, To: s.deps.Now(), CallID: strings.TrimSpace(in.CallID), What: in.What, When: in.When, Expected: in.Expected}
	if in.To != nil {
		r.To = *in.To
	}
	r.From = r.To.Add(-support.DefaultWindow)
	if in.From != nil {
		r.From = *in.From
	}
	c.Note("from", r.From.UTC().Format(time.RFC3339))
	c.Note("to", r.To.UTC().Format(time.RFC3339))
	probe := r
	probe.ID = strings.Repeat("0", 32) // the real one is given by Ask
	if err := probe.Check(s.deps.Now()); err != nil {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "%s", err.Error())
	}
	id, err := b.Ask(r, s.chartNumbers())
	if err != nil {
		return nil, s.supportError(err)
	}
	c.Target(id)
	go s.tellBundle(b, id, c.actor, c.role, c.Source)
	return SupportAsked{ID: id}, nil
}

// chartNumbers are the numbers of the charts, which are only in the memory of this service.
func (s *Server) chartNumbers() []byte {
	var all []*metricshist.Result
	for _, d := range metricshist.Dashboards() {
		if r, err := s.hist.Query(d.UID, "24h", s.deps.Now()); err == nil {
			all = append(all, r)
		}
	}
	b, err := json.Marshal(map[string]any{"dashboards": all})
	if err != nil || len(b) > support.MaxMetrics {
		return nil
	}
	return b
}

// bundlePoll is how often the end of a bundle is looked for.
var bundlePoll = 2 * time.Second

// tellBundle records what became of a bundle, with the fingerprint of the file: when it was asked for, there was none yet. (A bundle that is finished while this
// service does not run is recorded in the journal by the helper only.)
func (s *Server) tellBundle(b *support.Client, id, actor, role, source string) {
	for end := time.Now().Add(support.MaxRun + 2*time.Minute); time.Now().Before(end); time.Sleep(bundlePoll) {
		st, err := b.Status()
		if err != nil || st.ID != id || st.State != support.StateDone && st.State != support.StateFailed {
			continue
		}
		e := audit.Event{Actor: actor, Role: role, Source: source, Action: "support.made", Target: id, Result: audit.ResultOK, Detail: map[string]string{"sha256": st.SHA256, "bytes": strconv.FormatInt(st.Size, 10)}}
		if st.State == support.StateFailed {
			e.Result, e.Detail = audit.ResultError, map[string]string{"reason": st.Detail}
		}
		if _, err := s.deps.Audit.Append(e); err != nil {
			s.deps.Logf("api: audit failed: %v", err)
		}
		return
	}
}

func (s *Server) supportError(err error) error {
	if errors.Is(err, support.ErrBusy) {
		return errf(http.StatusConflict, "busy", "a support bundle is being made: wait for its end")
	}
	s.deps.Logf("api: %v", err)
	return errf(http.StatusInternalServerError, "failed", "the request could not be left for the helper")
}

func (s *Server) supportDelete(c *Call) (any, error) {
	b, err := s.supportClient()
	if err != nil {
		return nil, err
	}
	if st, err := b.Status(); err == nil && st.ID != "" {
		c.Target(st.ID)
	}
	id, err := b.Ask(support.Request{Action: support.ActionDelete, By: c.P.Name}, nil)
	if err != nil {
		return nil, s.supportError(err)
	}
	return SupportAsked{ID: id}, nil
}

// lockedFile lets the next download go when it is closed.
type lockedFile struct {
	*os.File
	done func()
	once sync.Once
}

func (f *lockedFile) Close() error {
	defer f.once.Do(f.done)
	return f.File.Close()
}

func (s *Server) supportDownload(c *Call) (any, error) {
	b, err := s.supportClient()
	if err != nil {
		return nil, err
	}
	if !s.bundle.TryLock() { // the limit of the speed is for one
		return nil, errf(http.StatusConflict, "busy", "the bundle is being downloaded: one download at a time")
	}
	f, st, err := b.Open()
	if err != nil {
		s.bundle.Unlock()
	}
	if errors.Is(err, support.ErrNoBundle) {
		return nil, errf(http.StatusNotFound, "not_found", "there is no finished support bundle")
	}
	if err != nil {
		s.deps.Logf("api: %v", err)
		return nil, errf(http.StatusInternalServerError, "failed", "the support bundle cannot be read")
	}
	c.Target(st.ID)
	c.Note("sha256", st.SHA256)
	c.Note("bytes", strconv.FormatInt(st.Size, 10))
	return Stream{ContentType: "application/octet-stream", Filename: st.Name, Size: st.Size, Body: &lockedFile{File: f, done: s.bundle.Unlock}}, nil
}
