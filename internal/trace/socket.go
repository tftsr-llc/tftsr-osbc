// SPDX-License-Identifier: AGPL-3.0-only

package trace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// SocketPath is where the management service asks osbc-trace. Its directory lets in the group of the service only.
const SocketPath = "/run/osbc-trace/trace.sock"

const (
	maxAsk    = 4 << 10
	maxAnswer = 48 << 20 // a call with all its messages, in JSON
)

type problem struct {
	Error string `json:"error"`
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Service) handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /trace", func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusOK, s.State()) })
	m.HandleFunc("POST /trace", func(w http.ResponseWriter, r *http.Request) {
		var f Filter
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAsk))
		d.DisallowUnknownFields()
		if err := d.Decode(&f); err != nil {
			reply(w, http.StatusBadRequest, problem{"trace: the request cannot be read"})
			return
		}
		if err := f.Validate(); err != nil {
			reply(w, http.StatusBadRequest, problem{err.Error()})
			return
		}
		switch err := s.Start(f); {
		case errors.Is(err, ErrRunning):
			reply(w, http.StatusConflict, problem{err.Error()})
		case err != nil:
			reply(w, http.StatusBadGateway, problem{err.Error()})
		default:
			reply(w, http.StatusOK, struct{}{})
		}
	})
	m.HandleFunc("DELETE /trace", func(w http.ResponseWriter, _ *http.Request) {
		if err := s.Clear(); err != nil {
			reply(w, http.StatusBadGateway, problem{err.Error()})
			return
		}
		reply(w, http.StatusOK, struct{}{})
	})
	m.HandleFunc("GET /calls/{id}", func(w http.ResponseWriter, r *http.Request) {
		c, ok := s.Call(r.PathValue("id"))
		if !ok {
			reply(w, http.StatusNotFound, problem{ErrNoCall.Error()})
			return
		}
		reply(w, http.StatusOK, c)
	})
	return m
}

// Run serves the socket at path until ctx ends. A trace an earlier run of the service left in the signalling service is ended first.
func (s *Service) Run(ctx context.Context, path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("trace: %w", err)
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return fmt.Errorf("trace: %w", err)
	}
	if err := os.Chmod(path, 0o660); err != nil { //nolint:gosec // the group is the management service's way in
		_ = l.Close()
		return fmt.Errorf("trace: %w", err)
	}
	_ = s.Clear() // the signalling service may not be up yet: Start does it again
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	end := make(chan struct{})
	go func() {
		s.loop(ctx)
		_ = srv.Close()
		close(end)
	}()
	err = srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) { // the loop ended it, with ctx
		<-end
		return nil
	}
	return err
}

// Client asks osbc-trace.
type Client struct{ http *http.Client }

// NewClient is a client of the socket at path.
func NewClient(path string) *Client {
	return &Client{http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		}}}}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://trace"+path, body)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("trace: the trace service does not answer: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	d := json.NewDecoder(io.LimitReader(res.Body, maxAnswer))
	if res.StatusCode != http.StatusOK {
		var p problem
		_ = d.Decode(&p)
		switch res.StatusCode {
		case http.StatusConflict:
			return ErrRunning
		case http.StatusNotFound:
			return ErrNoCall
		}
		return errors.New(p.Error)
	}
	if out == nil {
		return nil
	}
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("trace: the answer of the trace service cannot be read: %w", err)
	}
	return nil
}

// Start arms a trace.
func (c *Client) Start(ctx context.Context, f Filter) error {
	return c.do(ctx, http.MethodPost, "/trace", f, nil)
}

// State is the trace as it is now.
func (c *Client) State(ctx context.Context) (State, error) {
	var s State
	err := c.do(ctx, http.MethodGet, "/trace", nil, &s)
	return s, err
}

// Clear ends the trace and forgets it.
func (c *Client) Clear(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, "/trace", nil, nil)
}

// Call is one call with its messages, by the id of the list.
func (c *Client) Call(ctx context.Context, id string) (Call, error) {
	if !callKey.MatchString(id) {
		return Call{}, ErrNoCall
	}
	var x Call
	err := c.do(ctx, http.MethodGet, "/calls/"+id, nil, &x)
	return x, err
}
