// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// OTLPConfig says where alarm events (as log records) and, when asked, metrics are sent: an OpenTelemetry collector's OTLP/HTTP endpoint
// over HTTPS, in the JSON encoding of the protocol. URL is the base ("https://collector:4318", or with a path prefix); the signals go to
// <URL>/v1/logs and <URL>/v1/metrics. The server's certificate is always checked; a bearer token may be read from a file.
type OTLPConfig struct {
	URL        string
	ServerName string
	CAFile     string
	CertFile   string
	KeyFile    string
	BearerFile string
	Hostname   string
	Version    string // the version of the build, a resource attribute
}

// OTLP is the channel to a collector.
type OTLP struct {
	base    string
	bearer  string
	host    string
	version string
	client  *http.Client
}

// NewOTLP checks the configuration and reads the files.
func NewOTLP(cfg OTLPConfig) (*OTLP, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || strings.Contains(u.Path, "..") || u.Opaque != "" {
		return nil, errors.New("alarm: an OTLP endpoint is an https URL with a host, no user name, query or fragment (a path prefix is allowed)")
	}
	if cfg.Hostname == "" {
		cfg.Hostname, _ = os.Hostname()
	}
	t, err := tlsConfig(cfg.ServerName, u.Hostname(), cfg.CAFile, cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	base := (&url.URL{Scheme: "https", Host: u.Host, Path: strings.TrimRight(u.Path, "/"), RawPath: strings.TrimRight(u.RawPath, "/")}).String()
	if _, err := url.Parse(base + "/v1/logs"); err != nil {
		return nil, errors.New("alarm: the OTLP URL cannot be used to make requests")
	}
	o := &OTLP{base: base, host: cfg.Hostname, version: cfg.Version, client: httpClient(t)}
	if cfg.BearerFile != "" {
		b, err := readSecret(cfg.BearerFile)
		if err != nil {
			return nil, fmt.Errorf("alarm: the OTLP token: %w", err)
		}
		if !bearerRe.Match(b) {
			return nil, errors.New("alarm: the OTLP token must be made of letters, digits and - . _ ~ + / = only (RFC 6750)")
		}
		o.bearer = string(b)
	}
	return o, nil
}

type otlpKV struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func otlpStr(k, v string) otlpKV { return otlpKV{Key: k, Value: map[string]any{"stringValue": v}} }

// otlpInt: a 64-bit integer is a string in the JSON encoding of OTLP.
func otlpInt(k string, v uint64) otlpKV {
	return otlpKV{Key: k, Value: map[string]any{"intValue": strconv.FormatUint(v, 10)}}
}

// OTLPResource is the resource every signal of this service carries.
func (o *OTLP) resource() map[string]any {
	attrs := []otlpKV{otlpStr("service.name", "osbc"), otlpStr("host.name", o.host)}
	if o.version != "" {
		attrs = append(attrs, otlpStr("service.version", o.version))
	}
	return map[string]any{"attributes": attrs}
}

// otlpSeverity maps an alarm to the severity number and text of OpenTelemetry (FATAL 21, ERROR 17, WARN 13 and 14, INFO 9). A cleared
// alarm and an acknowledgement are information whatever the alarm's severity was.
func otlpSeverity(s Severity, kind string) (int, string) {
	if kind == "cleared" || kind == "acked" {
		return 9, "INFO"
	}
	switch s {
	case Critical:
		return 21, "FATAL"
	case Major:
		return 17, "ERROR"
	case Minor:
		return 14, "WARN2"
	case Warning:
		return 13, "WARN"
	}
	return 9, "INFO"
}

// Send posts the event as one log record.
func (o *OTLP) Send(ctx context.Context, ev Event) error {
	a := ev.Alarm
	num, text := otlpSeverity(a.Severity, ev.Kind)
	state := map[string]string{"raised": "raised", "repeated": "raised", "acked": "acknowledged", "cleared": "cleared", "heartbeat": "heartbeat"}[ev.Kind] // as the syslog channel says it
	body := a.Title
	if a.Detail != "" {
		body += ": " + a.Detail
	}
	attrs := []otlpKV{otlpStr("event.name", "osbc.alarm."+ev.Kind), otlpStr("alarm.id", a.ID), otlpStr("alarm.key", a.Key), otlpStr("alarm.severity", string(a.Severity)),
		otlpStr("alarm.state", state), otlpInt("alarm.seq", a.Seq), otlpInt("event.seq", ev.Seq)}
	if a.AckedBy != "" {
		attrs = append(attrs, otlpStr("alarm.acked_by", a.AckedBy))
	}
	doc := map[string]any{"resourceLogs": []any{map[string]any{
		"resource": o.resource(),
		"scopeLogs": []any{map[string]any{
			"scope": map[string]any{"name": "osbc.alarm"},
			"logRecords": []any{map[string]any{
				"timeUnixNano":         strconv.FormatInt(ev.Time.UnixNano(), 10),
				"observedTimeUnixNano": strconv.FormatInt(ev.Time.UnixNano(), 10),
				"severityNumber":       num,
				"severityText":         text,
				"body":                 map[string]any{"stringValue": body},
				"attributes":           attrs,
			}},
		}},
	}}}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return o.post(ctx, "/v1/logs", b)
}

// WriteMetrics posts an ExportMetricsServiceRequest (JSON) built by the caller.
func (o *OTLP) WriteMetrics(ctx context.Context, body []byte) error {
	return o.post(ctx, "/v1/metrics", body)
}

// SendLogs posts an ExportLogsServiceRequest (JSON) built by the caller to <URL>/v1/logs, with the same TLS checks and token as the alarm events (the
// journal shipper, internal/logfwd, builds its own records). An answer that is not a 2xx is an error; one that says the request itself is refused is a *Rejected.
func (o *OTLP) SendLogs(ctx context.Context, body []byte) error {
	return o.post(ctx, "/v1/logs", body)
}

func (o *OTLP) post(ctx context.Context, path string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.base+path, bytes.NewReader(body))
	if err != nil {
		return scrub(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "osbc-alarm/1")
	if o.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+o.bearer)
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return fmt.Errorf("posting to the OTLP endpoint: %w", scrub(err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return statusError("the OTLP endpoint", resp.StatusCode)
	}
	return nil
}
