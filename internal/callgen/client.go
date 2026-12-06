// SPDX-License-Identifier: AGPL-3.0-only

// Package callgen is a small client for the tftsr-callgen REST API, used by
// the SBC smoke and conformance tests to place calls through the SBC.
package callgen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Call states reported by callgen.
const (
	StateNew       = "new"
	StateRinging   = "ringing"
	StateConnected = "connected"
	StateEnded     = "ended"
	StateFailed    = "failed"
)

const maxBody = 4 << 20

// MakeCallRequest is the subset of callgen's POST /api/v1/calls body we use.
type MakeCallRequest struct {
	RequestURI    string            `json:"requestUri"`
	CallingNumber string            `json:"callingNumber"`
	Headers       map[string]string `json:"headers,omitempty"`
	TemplateID    string            `json:"templateId,omitempty"`
	Media         *Media            `json:"media,omitempty"`
	WaitForAnswer *bool             `json:"waitForAnswer,omitempty"`
}

// Media selects the audio callgen sends.
type Media struct {
	Enabled   bool   `json:"enabled"`
	AudioFile string `json:"audioFile,omitempty"`
	Loop      bool   `json:"loop,omitempty"`
}

// MediaStats are RTP counters for a call.
type MediaStats struct {
	TxPackets  uint64  `json:"txPackets"`
	RxPackets  uint64  `json:"rxPackets"`
	RxLost     int64   `json:"rxLost"`
	RxJitterMs float64 `json:"rxJitterMs"`
}

// CallInfo is the subset of callgen's call JSON we use.
type CallInfo struct {
	ID         string            `json:"id"`
	State      string            `json:"state"`
	Direction  string            `json:"direction,omitempty"`
	Error      string            `json:"error,omitempty"`
	SIPCallID  string            `json:"sipCallId,omitempty"`
	SIPHeaders map[string]string `json:"sipHeaders,omitempty"`
	RTP        *MediaStats       `json:"rtp,omitempty"`
}

// MediaFlowing reports two-way RTP.
func (c CallInfo) MediaFlowing() bool {
	return c.RTP != nil && c.RTP.TxPackets > 0 && c.RTP.RxPackets > 0
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func validID(id string) error {
	if id == "." || id == ".." || !idRe.MatchString(id) {
		return errors.New("callgen: invalid call id")
	}
	return nil
}

// CallFailedError is returned when callgen reports the call as failed, for
// example because the SBC answered with a 4xx/5xx.
type CallFailedError struct{ Info CallInfo }

func (e *CallFailedError) Error() string {
	if e.Info.Error == "" {
		return "callgen: call failed (no reason given)"
	}
	return "callgen: call failed: " + clean(e.Info.Error)
}

// clean makes server-supplied text safe for logs: it is capped and quoted, so
// control characters (CR, LF, ESC) are escaped rather than emitted.
func clean(s string) string {
	const maxRunes = 200
	r := []rune(s)
	if len(r) > maxRunes {
		r = append(r[:maxRunes], '…')
	}
	return strconv.Quote(string(r))
}

// Client talks to one callgen instance.
type Client struct {
	base *url.URL
	hc   *http.Client
}

// New validates baseURL (http or https, a host, no userinfo, query or
// fragment) and returns a client. A path prefix is kept. Redirects are never
// followed.
func New(baseURL string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, errors.New("callgen: invalid base URL (unparseable)")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(baseURL, "?#") {
		// Deliberately does not echo the input: it may carry credentials.
		return nil, errors.New("callgen: invalid base URL (need http(s)://host[/prefix] with no userinfo, query or fragment)")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{base: u, hc: &cp}, nil
}

func (c *Client) do(ctx context.Context, method string, in, out any, elems ...string) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.JoinPath(elems...).String(), body)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		_ = resp.Body.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return resp.StatusCode, err
	}
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	if len(raw) > maxBody {
		if ok {
			return resp.StatusCode, errors.New("callgen: response too large")
		}
		raw = raw[:maxBody]
	}
	if out != nil && len(raw) > 0 {
		if uerr := json.Unmarshal(raw, out); uerr != nil && ok {
			return resp.StatusCode, fmt.Errorf("callgen: decode response: %w", uerr)
		} // non-2xx bodies are best effort
	}
	return resp.StatusCode, nil
}

// PlaceCall starts an outbound call. A call callgen reports as failed is
// returned as *CallFailedError.
func (c *Client) PlaceCall(ctx context.Context, r MakeCallRequest) (CallInfo, error) {
	var ci CallInfo
	code, err := c.do(ctx, http.MethodPost, r, &ci, "api", "v1", "calls")
	if err != nil {
		return ci, err
	}
	if ci.State == StateFailed {
		return ci, &CallFailedError{Info: ci}
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return ci, &HTTPError{Op: "place call", Code: code}
	}
	if err := validID(ci.ID); err != nil {
		return ci, fmt.Errorf("callgen: place call: bad call id in response: %w", err)
	}
	return ci, nil
}

// GetCall fetches one call.
func (c *Client) GetCall(ctx context.Context, id string) (CallInfo, error) {
	var ci CallInfo
	if err := validID(id); err != nil {
		return ci, err
	}
	code, err := c.do(ctx, http.MethodGet, nil, &ci, "api", "v1", "calls", id)
	return ci, checkCall("get call", id, code, ci, err)
}

// ListCalls returns the calls callgen holds, incoming and outgoing.
func (c *Client) ListCalls(ctx context.Context) ([]CallInfo, error) {
	var out struct {
		Calls []CallInfo `json:"calls"`
	}
	code, err := c.do(ctx, http.MethodGet, nil, &out, "api", "v1", "calls")
	switch {
	case err != nil:
		return nil, err
	case code != http.StatusOK:
		return nil, &HTTPError{Op: "list calls", Code: code}
	}
	return out.Calls, nil
}

// Hangup ends one call.
func (c *Client) Hangup(ctx context.Context, id string) (CallInfo, error) {
	var ci CallInfo
	if err := validID(id); err != nil {
		return ci, err
	}
	code, err := c.do(ctx, http.MethodDelete, nil, &ci, "api", "v1", "calls", id)
	return ci, checkCall("hangup", id, code, ci, err)
}

// checkCall requires HTTP 200 and a body that describes the call we asked about.
func checkCall(op, id string, code int, ci CallInfo, err error) error {
	switch {
	case err != nil:
		return err
	case code != http.StatusOK:
		return &HTTPError{Op: op, Code: code}
	case ci.ID != id:
		return fmt.Errorf("%w: %s: response does not describe call %q", ErrMismatch, op, id)
	}
	return nil
}

// HTTPError is an unexpected HTTP status from callgen.
type HTTPError struct {
	Op   string
	Code int
}

func (e *HTTPError) Error() string { return fmt.Sprintf("callgen: %s: HTTP %d", e.Op, e.Code) }

// ErrMismatch means callgen answered about a different call than the one asked for.
var ErrMismatch = errors.New("callgen: mismatched response")

// permanent reports errors that polling again cannot fix: redirects (never
// followed), client errors (except request timeout and rate limiting) and
// identity mismatches. 5xx and network errors are transient.
func permanent(err error) bool {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Code >= 300 && he.Code < 500 && he.Code != http.StatusRequestTimeout && he.Code != http.StatusTooManyRequests
	}
	return errors.Is(err, ErrMismatch)
}

// Retryable reports whether err is worth retrying: not nil, not a redirect
// (never followed), not a 4xx other than 408 and 429, and not ErrMismatch.
// 5xx, 408, 429 and network errors, including a per-request http.Client
// timeout, are retryable.
//
// It deliberately does not look at context errors: an http.Client timeout also
// satisfies errors.Is(err, context.DeadlineExceeded) while the caller's context
// is still live. Callers must check their own ctx.Err() first, as WaitState does.
func Retryable(err error) bool { return err != nil && !permanent(err) }

func knownState(s string) bool { _, ok := stateRank[s]; return ok }

// stateRank orders the call lifecycle; a call past the target never goes back.
var stateRank = map[string]int{StateNew: 0, StateRinging: 1, StateConnected: 2, StateEnded: 3, StateFailed: 3}

// WaitState polls until the call reaches want. It fails fast when the call
// ends or fails first, and on timeout or context cancellation.
func (c *Client) WaitState(ctx context.Context, id, want string, every, timeout time.Duration) (CallInfo, error) {
	if every <= 0 || timeout <= 0 {
		return CallInfo{}, errors.New("callgen: WaitState needs positive interval and timeout")
	}
	if err := validID(id); err != nil {
		return CallInfo{}, err
	}
	if !knownState(want) {
		return CallInfo{}, fmt.Errorf("callgen: WaitState: unknown target state %q", want)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	t := time.NewTicker(every)
	defer t.Stop()
	var last CallInfo
	var lastErr error
	for {
		ci, err := c.GetCall(ctx, id)
		if err == nil {
			last, lastErr = ci, nil
			if ci.State == want {
				return ci, nil
			}
			if !knownState(ci.State) {
				return ci, fmt.Errorf("callgen: unknown call state %s", clean(ci.State))
			}
			if ci.State == StateFailed {
				return ci, &CallFailedError{Info: ci}
			}
			if stateRank[ci.State] > stateRank[want] || ci.State == StateEnded {
				msg := fmt.Sprintf("callgen: call is %s, will not reach %s", ci.State, want)
				if ci.Error != "" {
					msg += ": " + clean(ci.Error)
				}
				return ci, errors.New(msg)
			}
		} else if ctx.Err() == nil { // keep the real failure, not our own timeout
			if permanent(err) {
				return last, err
			}
			lastErr = err
		}
		select {
		case <-ctx.Done():
			verb := "timeout"
			if errors.Is(ctx.Err(), context.Canceled) {
				verb = "cancelled"
			}
			return last, errors.Join(
				fmt.Errorf("callgen: %s waiting for %s (last state %q)", verb, want, last.State), lastErr, ctx.Err())
		case <-t.C:
		}
	}
}
