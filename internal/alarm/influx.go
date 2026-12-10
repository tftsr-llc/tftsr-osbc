// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// InfluxConfig says where alarm events (and, when asked, metrics) are written: the write API of an InfluxDB 2 server over HTTPS, as line
// protocol with nanosecond timestamps, with an API token read from a file only its owner can read. The server's certificate is always checked.
type InfluxConfig struct {
	URL        string // https://host[:port], nothing after it
	Org        string
	Bucket     string
	TokenFile  string
	ServerName string
	CAFile     string
	CertFile   string
	KeyFile    string
	Hostname   string
}

// Influx is the channel to an InfluxDB server.
type Influx struct {
	writeURL string
	token    string
	host     string
	client   *http.Client
}

// NewInflux checks the configuration and reads the files.
func NewInflux(cfg InfluxConfig) (*Influx, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("alarm: an InfluxDB server is given as https://host[:port] only")
	}
	if cfg.Org == "" || cfg.Bucket == "" || strings.ContainsAny(cfg.Org+cfg.Bucket, "\r\n\x00") {
		return nil, errors.New("alarm: an InfluxDB channel needs an org and a bucket")
	}
	if cfg.Hostname == "" {
		cfg.Hostname, _ = os.Hostname()
	}
	t, err := tlsConfig(cfg.ServerName, u.Hostname(), cfg.CAFile, cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	if cfg.TokenFile == "" {
		return nil, errors.New("alarm: an InfluxDB channel needs a token file")
	}
	tok, err := readSecret(cfg.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("alarm: the InfluxDB token: %w", err)
	}
	if !bearerRe.Match(tok) {
		return nil, errors.New("alarm: the InfluxDB token must be made of letters, digits and - . _ ~ + / = only")
	}
	q := url.Values{"org": {cfg.Org}, "bucket": {cfg.Bucket}, "precision": {"ns"}}
	wu := (&url.URL{Scheme: "https", Host: u.Host, Path: "/api/v2/write", RawQuery: q.Encode()}).String()
	if _, err := url.Parse(wu); err != nil {
		return nil, errors.New("alarm: the InfluxDB URL cannot be used to make requests")
	}
	return &Influx{writeURL: wu, token: string(tok), host: cfg.Hostname, client: httpClient(t)}, nil
}

// httpClient is the client of a channel that posts: the given TLS configuration, no proxy, no redirects, a time limit.
func httpClient(t *tls.Config) *http.Client {
	return &http.Client{
		Timeout:       webhookTimeout,
		Transport:     &http.Transport{Proxy: nil, TLSClientConfig: t, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// WriteLines writes line protocol (one or more lines) to the bucket. Anything but a 2xx is an error.
func (i *Influx) WriteLines(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.writeURL, bytes.NewReader(body))
	if err != nil {
		return scrub(err)
	}
	req.Header.Set("Authorization", "Token "+i.token)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("User-Agent", "osbc-alarm/1")
	resp, err := i.client.Do(req)
	if err != nil {
		return fmt.Errorf("writing to InfluxDB: %w", scrub(err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return statusError("InfluxDB", resp.StatusCode)
	}
	return nil
}

// Send writes the event as one point.
func (i *Influx) Send(ctx context.Context, ev Event) error {
	a := ev.Alarm
	fields := []InfluxField{{"seq", a.Seq}, {"key", a.Key}, {"title", a.Title}, {"detail", a.Detail}, {"acked_by", a.AckedBy}}
	line := InfluxLine("osbc_alarm_event", [][2]string{{"host", i.host}, {"id", a.ID}, {"kind", ev.Kind}, {"severity", string(a.Severity)}}, fields, ev.Time)
	return i.WriteLines(ctx, append(line, '\n'))
}

// InfluxField is one field of a point: a string, an int64 or a uint64 (written as an integer), or a float64.
type InfluxField struct {
	Key   string
	Value any
}

var (
	measurementEsc = strings.NewReplacer(`\`, `\\`, ",", `\,`, " ", `\ `, "\n", "_", "\r", "_")
	tagEsc         = strings.NewReplacer(`\`, `\\`, ",", `\,`, "=", `\=`, " ", `\ `, "\n", "_", "\r", "_")
	stringEsc      = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", " ", "\r", " ")
)

// InfluxLine is one point in line protocol, without the newline: the measurement, tags (a tag with an empty value is left out, as the protocol
// has none), fields and the time in nanoseconds. Everything that could end the line or the element is escaped or replaced.
func InfluxLine(measurement string, tags [][2]string, fields []InfluxField, t time.Time) []byte {
	var b bytes.Buffer
	b.WriteString(measurementEsc.Replace(measurement))
	for _, kv := range tags {
		if kv[1] == "" {
			continue
		}
		b.WriteString("," + tagEsc.Replace(kv[0]) + "=" + tagEsc.Replace(kv[1]))
	}
	b.WriteByte(' ')
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(tagEsc.Replace(f.Key) + "=")
		switch v := f.Value.(type) {
		case string:
			b.WriteString(`"` + stringEsc.Replace(v) + `"`)
		case int64:
			b.WriteString(strconv.FormatInt(v, 10) + "i")
		case uint64:
			b.WriteString(strconv.FormatUint(v, 10) + "i")
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				v = 0
			}
			b.WriteString(strconv.FormatFloat(v, 'f', -1, 64))
		default:
			b.WriteString(`""`)
		}
	}
	b.WriteString(" " + strconv.FormatInt(t.UnixNano(), 10))
	return b.Bytes()
}
