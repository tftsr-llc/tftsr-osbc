// SPDX-License-Identifier: AGPL-3.0-only

// Package logfwd ships the systemd journal (the system logs: the signalling service, the media relay, the management service, the kernel, sshd, sudo) to an
// OpenTelemetry collector as OTLP logs (OTLP/HTTP, JSON encoding, HTTPS only), which can export them to Elasticsearch (Kibana), Loki or anything else.
//
// It reads the journal with journalctl (arguments, never a shell), batches the entries, posts them through the OTLP client of internal/alarm (the same
// TLS rules and bearer token as the alarm events) and moves its saved position (the journal cursor) only after the collector answered 2xx. A collector that is
// away is retried with a growing delay and nothing is read ahead of it (journalctl is held by the pipe), so memory stays bounded and nothing is lost that the
// journal still holds. Delivery is at least once: after a crash or a stop between the answer and the saved position, the last batch is sent again.
package logfwd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
)

// The limits of the configuration file and its values.
const (
	maxConfigFile   = 64 << 10
	maxUnits        = 64
	maxUnitLen      = 256
	defaultPriority = 6
	defaultBatch    = 200
	maxBatch        = 2000
	defaultSeconds  = 5
	maxSeconds      = 300
)

// unitRe is a unit name as systemd writes it (letters, digits and : _ . @ -), not starting with a dash so that it cannot be taken for an option.
var unitRe = regexp.MustCompile(`^[A-Za-z0-9:_.@][A-Za-z0-9:_.@-]*$`)

// Config is the shipper's configuration (/etc/osbc-logfwd/logship.json), after the defaults.
type Config struct {
	URL        string
	ServerName string
	CAFile     string
	CertFile   string
	KeyFile    string
	BearerFile string
	// MinPriority is the least important entry shipped, as a syslog priority: 0 emerg to 7 debug; 6 (info) ships everything but debug, 4 warnings and worse.
	MinPriority int
	// Units, when not empty, are the only units shipped (journalctl --unit).
	Units []string
	// FromStart ships the whole journal at the first start; otherwise the first start ships what comes after it.
	FromStart    bool
	BatchSize    int
	BatchSeconds int
}

type fileConfig struct {
	URL          string   `json:"url"`
	ServerName   string   `json:"server_name"`
	CAFile       string   `json:"ca_file"`
	CertFile     string   `json:"cert_file"`
	KeyFile      string   `json:"key_file"`
	BearerFile   string   `json:"bearer_file"`
	MinPriority  *int     `json:"min_priority"`
	Units        []string `json:"units"`
	FromStart    bool     `json:"from_start"`
	BatchSize    *int     `json:"batch_size"`
	BatchSeconds *int     `json:"batch_seconds"`
}

// LoadConfig reads the file with the rules of the other configuration files of the SBC: a plain file (a link is refused), not writable by group or others,
// of a sane size, one JSON document, no key it does not know. An absent file is an error that satisfies errors.Is(err, fs.ErrNotExist).
func LoadConfig(path string) (Config, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // the path is the operator's, checked below
	if err != nil {
		return Config{}, fmt.Errorf("logfwd: the configuration file: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return Config{}, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > maxConfigFile {
		return Config{}, errors.New("logfwd: the configuration file must be a plain file that group and others cannot write, of a sane size")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfigFile+1))
	if err != nil {
		return Config{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var fc fileConfig
	if err := dec.Decode(&fc); err != nil {
		return Config{}, fmt.Errorf("logfwd: the configuration file: %w", err)
	}
	if dec.More() {
		return Config{}, errors.New("logfwd: the configuration file holds more than one document")
	}
	return fc.resolve()
}

func (fc fileConfig) resolve() (Config, error) {
	c := Config{URL: fc.URL, ServerName: fc.ServerName, CAFile: fc.CAFile, CertFile: fc.CertFile, KeyFile: fc.KeyFile, BearerFile: fc.BearerFile,
		MinPriority: defaultPriority, Units: fc.Units, FromStart: fc.FromStart, BatchSize: defaultBatch, BatchSeconds: defaultSeconds}
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return Config{}, errors.New("logfwd: url is an https URL of the collector with a host, no user name, query or fragment")
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return Config{}, errors.New("logfwd: cert_file and key_file go together")
	}
	if fc.MinPriority != nil {
		if *fc.MinPriority < 0 || *fc.MinPriority > 7 {
			return Config{}, errors.New("logfwd: min_priority is 0 (emergency) to 7 (debug)")
		}
		c.MinPriority = *fc.MinPriority
	}
	if fc.BatchSize != nil {
		if *fc.BatchSize < 1 || *fc.BatchSize > maxBatch {
			return Config{}, fmt.Errorf("logfwd: batch_size is 1 to %d", maxBatch)
		}
		c.BatchSize = *fc.BatchSize
	}
	if fc.BatchSeconds != nil {
		if *fc.BatchSeconds < 1 || *fc.BatchSeconds > maxSeconds {
			return Config{}, fmt.Errorf("logfwd: batch_seconds is 1 to %d", maxSeconds)
		}
		c.BatchSeconds = *fc.BatchSeconds
	}
	if len(c.Units) > maxUnits {
		return Config{}, fmt.Errorf("logfwd: at most %d units", maxUnits)
	}
	for _, un := range c.Units {
		if len(un) > maxUnitLen || !unitRe.MatchString(un) {
			return Config{}, errors.New("logfwd: a unit is a unit name (letters, digits and : _ . @ -, not starting with a dash)")
		}
	}
	return c, nil
}
