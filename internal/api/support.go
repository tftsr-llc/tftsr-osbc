// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"slices"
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
	// Refused is the last request when it was refused and the bundle before it stays.
	Refused *support.End `json:"refused,omitempty"`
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
	refused := st.Refused()
	st.Ends = nil
	out := SupportState{Host: host, Status: st, Refused: refused, Contents: support.Contents(), NeverIn: support.NeverIn(), MaxHours: int(support.MaxWindow / time.Hour)}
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
	if r.ID, err = support.NewID(); err != nil {
		return nil, s.supportError(err)
	}
	if err := r.Check(s.deps.Now()); err != nil {
		return nil, errf(http.StatusUnprocessableEntity, "invalid", "%s", err.Error())
	}
	if err := s.expect(b, asked{ID: r.ID, Actor: c.actor, Role: c.role, Source: c.Source, At: s.deps.Now()}); err != nil {
		return nil, s.supportError(err)
	}
	if _, err := b.Ask(r, s.chartNumbers()); err != nil {
		s.forget(b, r.ID)
		return nil, s.supportError(err)
	}
	c.Target(r.ID)
	s.tellBundles(b)
	return SupportAsked{ID: r.ID}, nil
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

const (
	askedFile = "asked.json" // in the spool: who asked for the bundles whose end is not in the audit log yet
	maxAsked  = 256 << 10
	tellLimit = support.MaxRun + 2*time.Minute
)

// asked is a request whose end is still to be recorded.
type asked struct {
	ID     string    `json:"id"`
	Actor  string    `json:"actor"`
	Role   string    `json:"role"`
	Source string    `json:"source"`
	At     time.Time `json:"at"`
}

// teller records what became of each bundle, with the fingerprint of the file: when it was asked for, there was none yet. Who asked is kept on the disk until the
// record is written, so that a restart of this service, or another request at once, does not lose it: better a record twice than none.
type teller struct {
	mu    sync.Mutex
	going bool
}

func readAsked(b *support.Client) ([]asked, error) {
	root, err := os.OpenRoot(b.Spool)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	raw, err := support.ReadFile(root, askedFile, maxAsked)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var list []asked
	if err == nil {
		err = json.Unmarshal(raw, &list)
	}
	return list, err
}

func writeAsked(b *support.Client, list []asked) error {
	root, err := os.OpenRoot(b.Spool)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if len(list) == 0 {
		if err := root.Remove(askedFile); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return support.WriteFile(root, askedFile, raw)
}

// expect adds a request, before it is left for the helper.
func (s *Server) expect(b *support.Client, a asked) error {
	s.teller.mu.Lock()
	defer s.teller.mu.Unlock()
	list, err := readAsked(b)
	if err != nil {
		s.deps.Logf("api: who asked for the support bundles before cannot be read: %v", err)
		list = nil
	}
	return writeAsked(b, append(list, a))
}

// forget takes requests out of the list.
func (s *Server) forget(b *support.Client, ids ...string) {
	s.teller.mu.Lock()
	defer s.teller.mu.Unlock()
	list, err := readAsked(b)
	if err == nil {
		err = writeAsked(b, slices.DeleteFunc(list, func(a asked) bool { return slices.Contains(ids, a.ID) }))
	}
	if err != nil {
		s.deps.Logf("api: %v", err)
	}
}

// tellBundles has the ends recorded until no request is left. One of them runs at a time.
func (s *Server) tellBundles(b *support.Client) {
	s.teller.mu.Lock()
	defer s.teller.mu.Unlock()
	if s.teller.going {
		return
	}
	s.teller.going = true
	go func() {
		for s.tellSome(b) {
			time.Sleep(bundlePoll)
		}
	}()
}

// tellSome records the ends that are known, and says whether some are still to come.
func (s *Server) tellSome(b *support.Client) bool {
	s.teller.mu.Lock()
	list, err := readAsked(b)
	if err != nil || len(list) == 0 {
		if err != nil {
			s.deps.Logf("api: who asked for a support bundle cannot be read: %v", err)
		}
		s.teller.going = false
		s.teller.mu.Unlock()
		return false
	}
	s.teller.mu.Unlock()
	st, err := b.Status()
	if err != nil {
		st = support.Status{}
	}
	var told []string
	for _, a := range list {
		e := audit.Event{Actor: a.Actor, Role: a.Role, Source: a.Source, Action: "support.made", Target: a.ID, Result: audit.ResultOK}
		age := s.deps.Now().Sub(a.At)
		switch end, ok := st.EndOf(a.ID); {
		case ok && end.State == support.StateDone:
			e.Detail = map[string]string{"sha256": end.SHA256, "bytes": strconv.FormatInt(end.Size, 10)}
		case ok:
			e.Result, e.Detail = audit.ResultError, map[string]string{"reason": end.Detail}
		case age > tellLimit || age < -tellLimit: // (a clock that was set)
			e.Result, e.Detail = audit.ResultError, map[string]string{"reason": "its end is not known: see the journal of osbc-support.service"}
		default:
			continue
		}
		if _, err := s.deps.Audit.Append(e); err != nil {
			s.deps.Logf("api: audit failed: %v", err) // it is tried again
			continue
		}
		told = append(told, a.ID)
	}
	if len(told) > 0 {
		s.forget(b, told...)
	}
	return true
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
