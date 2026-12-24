// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	maxResponse    = 8 << 20
	requestTimeout = 27 * time.Minute // a commit applies through the helper (up to 24 minutes) and the service waits up to 25 minutes for it
)

// APIError is an answer of the API that is not a success.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("%s (%d)", e.Code, e.Status)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Client talks to the management API.
type Client struct {
	Base  *url.URL
	HTTP  *http.Client
	Token string
}

// NewClient makes a client of the API at server (an https URL). The server's certificate is always verified: against the CAs in caFile, or
// the system's when it is empty. There is no way to switch that off.
func NewClient(server, caFile, token string) (*Client, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil {
		return nil, fmt.Errorf("the server must be an https URL such as https://192.0.2.10:8443, not %q", server)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		b, err := os.ReadFile(caFile) //nolint:gosec // the operator's path
		if err != nil {
			return nil, fmt.Errorf("the CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s holds no certificate", caFile)
		}
		cfg.RootCAs = pool
	}
	return &Client{
		Base:  &url.URL{Scheme: "https", Host: u.Host},
		Token: token,
		HTTP: &http.Client{
			Timeout:   requestTimeout,
			Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true},
			// a redirect would carry the token to another place
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Do sends a request with a JSON body (nil for none) and decodes a JSON answer into out (nil to ignore it). raw, when not nil, receives the
// body as it came.
func (c *Client) Do(ctx context.Context, method, path string, in, out any, raw *[]byte) error {
	var rd io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	u := *c.Base
	p, q, _ := strings.Cut(path, "?")
	// p is escaped (url.PathEscape of the names in it): Path holds it unescaped and RawPath as it goes on the wire, so it is escaped once
	if up, err := url.PathUnescape(p); err == nil && up != p {
		u.Path, u.RawPath = up, p
	} else {
		u.Path = p
	}
	u.RawQuery = q
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the server: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(b) > maxResponse {
		return errors.New("the answer cannot be read or is too large")
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(b, &e) != nil || e.Error.Code == "" {
			return &APIError{Status: resp.StatusCode, Code: "http_" + fmt.Sprint(resp.StatusCode)}
		}
		return &APIError{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	}
	if raw != nil {
		*raw = b
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("the answer is not what this client expects: %w", err)
		}
	}
	return nil
}
