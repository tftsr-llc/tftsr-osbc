// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// MaxChannelsDocument bounds the channels file.
const MaxChannelsDocument = 1 << 20

// ChannelsFileName is the name of the channels file in the folder of the service.
const ChannelsFileName = "alarms.json"

var secretNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// CheckChannelsDocument checks a channels file as the web interface is about to write it, without opening anything: one strict document, at most MaxChannels
// channels with their settings valid for their type, and every file a channel names (the CA, the certificate and key, the tokens and passwords) directly in
// secretDir under an ordinary name, never the channels file itself. A path somewhere else would make the service read what the administrator who wrote it
// may not read themselves.
func CheckChannelsDocument(b []byte, secretDir string) (ChannelsFile, error) {
	var cf ChannelsFile
	if len(b) == 0 || len(b) > MaxChannelsDocument {
		return cf, errors.New("alarm: the channels file is empty or too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cf); err != nil {
		return cf, fmt.Errorf("alarm: the channels file: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return cf, errors.New("alarm: the channels file holds more than one document")
	}
	if len(cf.Channels) > MaxChannels {
		return cf, fmt.Errorf("alarm: at most %d channels", MaxChannels)
	}
	if err := checkHeartbeat(cf.HeartbeatSeconds); err != nil {
		return cf, fmt.Errorf("alarm: the channels file: %w", err)
	}
	seen := map[string]bool{}
	for _, c := range cf.Channels {
		if !channelNameRe.MatchString(c.Name) || seen[c.Name] {
			return cf, fmt.Errorf("alarm: the channel name %q must be unique and match %s", c.Name, channelNameRe)
		}
		seen[c.Name] = true
		if _, ok := allowedFields[c.Type]; !ok {
			return cf, fmt.Errorf("alarm: channel %q: the type must be syslog, webhook, influxdb, otlp or snmpv3, not %q", c.Name, c.Type)
		}
		if c.MinSeverity != "" {
			if _, ok := severityRank[Severity(c.MinSeverity)]; !ok {
				return cf, fmt.Errorf("alarm: channel %q: min_severity must be critical, major, minor, warning or info", c.Name)
			}
		}
		if err := c.checkFields(); err != nil {
			return cf, fmt.Errorf("alarm: channel %q: %w", c.Name, err)
		}
		if c.HeartbeatSeconds != nil {
			if err := checkHeartbeat(*c.HeartbeatSeconds); err != nil {
				return cf, fmt.Errorf("alarm: channel %q: %w", c.Name, err)
			}
		}
		if c.MetricsEverySeconds != 0 && (c.MetricsEverySeconds < 10 || c.MetricsEverySeconds > 3600) {
			return cf, fmt.Errorf("alarm: channel %q: metrics_every_seconds is 0 (no metrics) or 10 to 3600", c.Name)
		}
		for field, p := range map[string]string{"ca_file": c.CAFile, "cert_file": c.CertFile, "key_file": c.KeyFile, "secret_file": c.SecretFile, "bearer_file": c.BearerFile,
			"token_file": c.TokenFile, "auth_password_file": c.AuthPasswordFile, "priv_password_file": c.PrivPasswordFile} {
			if p == "" {
				continue
			}
			base := filepath.Base(p)
			if filepath.Clean(p) != p || filepath.Dir(p) != filepath.Clean(secretDir) || !secretNameRe.MatchString(base) || base == ChannelsFileName {
				return cf, fmt.Errorf("alarm: channel %q: %s is a file directly in %s", c.Name, field, secretDir)
			}
		}
	}
	return cf, nil
}

// ValidateChannels checks the document and then builds the channels exactly as the service does at its start (the files are opened and read, the endpoints
// are checked), in a state folder of its own that is thrown away, and closes them. A document that passes is one the service starts with.
func ValidateChannels(b []byte, secretDir, hostname, version string) error {
	if _, err := CheckChannelsDocument(b, secretDir); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "osbc-channels-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	p := filepath.Join(tmp, ChannelsFileName)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return err
	}
	cs, err := LoadChannels(p, hostname, version, tmp)
	if err != nil {
		return err
	}
	closeAll(cs)
	return nil
}

// CollectorChannel is the name of the audit collector's channel, which the service makes itself when it has a collector.
const CollectorChannel = "syslog"

// ErrCollectorName says that the channels file uses that name.
var ErrCollectorName = errors.New("a channel is named \"" + CollectorChannel + "\", which is the name of the audit collector's channel (-syslog-addr): give it another name")

// CheckStart loads the channels file as the service does when it starts and says why it would not start with it. It changes nothing: the SNMP engine states, which a
// start counts up, are read from stateDir and written to a folder that is thrown away. collector says whether the service forwards the audit log.
func CheckStart(path, hostname, version, stateDir string, collector bool) error {
	tmp, err := os.MkdirTemp("", "osbc-channels-")
	if err != nil {
		return errors.New("alarm: the channels cannot be checked: no temporary folder")
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	var states []string
	if stateDir != "" {
		states, _ = filepath.Glob(filepath.Join(stateDir, "snmpv3-*.json"))
	}
	for _, p := range states {
		// one that cannot be read is left as it is for the channel that uses it: a folder in its place is refused as the state itself would be
		if b, err := readStateFile(p); err != nil {
			err = os.Mkdir(filepath.Join(tmp, filepath.Base(p)), 0o700)
			if err != nil {
				return err
			}
		} else if err := os.WriteFile(filepath.Join(tmp, filepath.Base(p)), b, 0o600); err != nil {
			return err
		}
	}
	cs, err := LoadChannels(path, hostname, version, tmp)
	if err != nil {
		return err
	}
	defer closeAll(cs)
	for _, c := range cs {
		if collector && c.Name == CollectorChannel {
			return ErrCollectorName
		}
	}
	return nil
}
