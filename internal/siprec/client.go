// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
)

// ErrUnavailable is returned when the recording service cannot be reached.
var ErrUnavailable = errors.New("siprec: the recording service cannot be reached")

// ControlClient is the management service's side of Control.
type ControlClient struct {
	// Base is the service's address, such as http://127.0.0.1:8098.
	Base string
	HTTP *http.Client
}

const maxClientAnswer = 1 << 20

func (c *ControlClient) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: StartLimit + 5*time.Second}
}

type controlFailure struct {
	Error string `json:"error"`
	Kind  string `json:"kind"`
}

func (c *ControlClient) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxClientAnswer+1))
	if err != nil || len(raw) > maxClientAnswer {
		return errors.New("siprec: the recording service gave an answer that cannot be read")
	}
	if resp.StatusCode >= 400 {
		var f controlFailure
		if json.Unmarshal(raw, &f) != nil {
			return errors.New("siprec: the recording service refused the request")
		}
		switch f.Kind {
		case "no_call":
			return ErrNoCall
		case "not_recorded":
			return ErrNotRecorded
		case "no_server":
			return ErrNoServer
		case "limit":
			return ErrLimit
		case "no_audio":
			return ErrNoAudio
		case "no_ports":
			return ErrPorts
		case "no_media":
			return ErrMedia
		}
		return errors.New("siprec: " + clean(f.Error))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("siprec: the recording service gave an answer that is not understood")
	}
	return nil
}

// clean keeps the printable ASCII of a message of the service, at most 200 bytes.
func clean(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < 200; i++ {
		if s[i] >= 0x20 && s[i] < 0x7f {
			b = append(b, s[i])
		}
	}
	return string(b)
}

// Start asks for the recording of a call.
func (c *ControlClient) Start(ctx context.Context, callID string) (Status, error) {
	if !callIDOK(callID) {
		return Status{}, errors.New("siprec: the Call-ID is empty, too long or has characters it cannot")
	}
	var st Status
	err := c.do(ctx, http.MethodPost, "/v1/recordings", startJSON{CallID: callID}, &st)
	return st, err
}

// Stop ends the recording of a call.
func (c *ControlClient) Stop(ctx context.Context, callID string) error {
	if !callIDOK(callID) {
		return errors.New("siprec: the Call-ID is empty, too long or has characters it cannot")
	}
	return c.do(ctx, http.MethodDelete, "/v1/recordings/"+url.PathEscape(callID), nil, nil)
}

// List gives the calls that are held.
func (c *ControlClient) List(ctx context.Context) ([]Status, error) {
	var out []Status
	err := c.do(ctx, http.MethodGet, "/v1/recordings", nil, &out)
	return out, err
}

// SetRole tells the recording service whether this node is the standby of a pair.
func (c *ControlClient) SetRole(ctx context.Context, standby bool) error {
	role := "active"
	if standby {
		role = "standby"
	}
	return c.do(ctx, http.MethodPut, "/v1/role", roleJSON{Role: role}, nil)
}
