// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"
)

// WebhookConfig says where alarms are posted: an HTTPS endpoint that takes one JSON document for each event. The certificate of the server is
// always checked (CAFile adds the authorities to trust; the system's are used when it is empty); a client certificate may be given. SecretFile
// holds the key of an HMAC-SHA256 over the body, sent as X-OSBC-Signature: sha256=<hex>, and BearerFile a token sent as an Authorization
// bearer. Both are read once, here, from files only their owner can read.
type WebhookConfig struct {
	URL        string
	ServerName string
	CAFile     string
	CertFile   string
	KeyFile    string
	SecretFile string
	BearerFile string
	Hostname   string
}

// Webhook is the channel to an endpoint.
type Webhook struct {
	url    string
	host   string
	secret []byte
	bearer string
	client *http.Client
}

// bearerRe is the token68 of RFC 6750: nothing that could end the header or start another.
var bearerRe = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

const (
	webhookTimeout = 15 * time.Second
	maxSecretFile  = 4096
)

// NewWebhook checks the configuration and reads the files.
func NewWebhook(cfg WebhookConfig) (*Webhook, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("alarm: a webhook is an https URL with a host, no user name and no fragment")
	}
	if cfg.Hostname == "" {
		cfg.Hostname, _ = os.Hostname()
	}
	t, err := tlsConfig(cfg.ServerName, u.Hostname(), cfg.CAFile, cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	w := &Webhook{url: u.String(), host: cfg.Hostname}
	if cfg.SecretFile != "" {
		b, err := readSecret(cfg.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("alarm: the webhook's secret: %w", err)
		}
		w.secret = b
	}
	if cfg.BearerFile != "" {
		b, err := readSecret(cfg.BearerFile)
		if err != nil {
			return nil, fmt.Errorf("alarm: the webhook's token: %w", err)
		}
		if !bearerRe.Match(b) {
			return nil, errors.New("alarm: the webhook's token must be made of letters, digits and - . _ ~ + / = only (RFC 6750)")
		}
		w.bearer = string(b)
	}
	w.client = httpClient(t)
	return w, nil
}

// readSecret reads a file that holds a secret: a regular file only its owner can read, of a sane size, not empty. A trailing newline is cut.
func readSecret(path string) ([]byte, error) {
	b, err := readFile(path, true)
	if err != nil {
		return nil, err
	}
	if len(b) > maxSecretFile {
		return nil, errors.New("too large")
	}
	b = bytes.TrimRight(b, "\r\n")
	if len(b) == 0 {
		return nil, errors.New("empty")
	}
	return b, nil
}

// tlsConfig is the client configuration of a channel: TLS 1.2 or later, the server's name checked (the host of the address when none is given),
// the authorities of the CA file when there is one, and a client certificate when asked.
func tlsConfig(serverName, host, caFile, certFile, keyFile string) (*tls.Config, error) {
	t := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if t.ServerName == "" {
		t.ServerName = host
	}
	if caFile != "" {
		b, err := readFile(caFile, false)
		if err != nil {
			return nil, fmt.Errorf("alarm: the CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("alarm: the CA file holds no certificate")
		}
		t.RootCAs = pool
	}
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, errors.New("alarm: a client certificate needs both the certificate and the key")
		}
		certPEM, err := readFile(certFile, false)
		if err != nil {
			return nil, fmt.Errorf("alarm: the client certificate: %w", err)
		}
		keyPEM, err := readFile(keyFile, true)
		if err != nil {
			return nil, fmt.Errorf("alarm: the client key: %w", err)
		}
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("alarm: the client certificate and key do not make a pair: %w", err)
		}
		t.Certificates = []tls.Certificate{c}
	}
	return t, nil
}

type webhookBody struct {
	Version int    `json:"version"`
	Host    string `json:"host"`
	Kind    string `json:"kind"`
	Time    string `json:"time"`
	Alarm   Alarm  `json:"alarm"`
}

// Send posts the event. Any answer but a 2xx is a failure (a redirect is not followed), and the event is tried again.
func (w *Webhook) Send(ctx context.Context, ev Event) error {
	body, err := json.Marshal(webhookBody{Version: 1, Host: w.host, Kind: ev.Kind, Time: ev.Time.UTC().Format(time.RFC3339Nano), Alarm: ev.Alarm})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "osbc-alarm/1")
	if w.secret != nil {
		m := hmac.New(sha256.New, w.secret)
		m.Write(body)
		req.Header.Set("X-OSBC-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	if w.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+w.bearer)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("posting to the webhook: %w", scrub(err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return statusError("the webhook", resp.StatusCode)
	}
	return nil
}

// scrub keeps the URL (a token may be in its query) out of an error that is shown and stored.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// Rejected says the server refused the event itself (the request was malformed, too large, or could not be processed), so that trying the same
// event again will get the same answer; any other failure (the server down, a bad credential, too many requests) says nothing about the event.
type Rejected struct {
	Who    string
	Status int
}

func (r *Rejected) Error() string { return fmt.Sprintf("%s refused the event (%d)", r.Who, r.Status) }

// statusError is the error for an answer that is not a 2xx.
func statusError(who string, status int) error {
	switch status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return &Rejected{Who: who, Status: status}
	}
	return fmt.Errorf("%s answered %d", who, status)
}
