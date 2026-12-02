// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

// Channel is a destination of alarms by its name.
type Channel struct {
	Name string
	Sink Sink
	// Close drops what the channel holds (a connection).
	Close func()
}

// ChannelConfig is one entry of the channels file. The fields of a type are refused on another.
type ChannelConfig struct {
	Name string `json:"name"`
	Type string `json:"type"` // syslog, webhook
	// MinSeverity is the least severe alarm the channel is given (critical, major, minor, warning or info; the default is info: all of them).
	MinSeverity string `json:"min_severity,omitempty"`

	// syslog (RFC 5424 over TLS)
	Addr string `json:"addr,omitempty"`
	// syslog and webhook
	ServerName string `json:"server_name,omitempty"`
	CAFile     string `json:"ca_file,omitempty"`
	CertFile   string `json:"cert_file,omitempty"`
	KeyFile    string `json:"key_file,omitempty"`
	// webhook
	URL        string `json:"url,omitempty"`
	SecretFile string `json:"secret_file,omitempty"`
	BearerFile string `json:"bearer_file,omitempty"`
}

// ChannelsFile is the file that says where alarms go.
type ChannelsFile struct {
	Channels []ChannelConfig `json:"channels"`
}

// MaxChannels bounds the channels file.
const MaxChannels = 16

var channelNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

var severityRank = map[Severity]int{Info: 0, Warning: 1, Minor: 2, Major: 3, Critical: 4}

// filtered passes only the alarms at least as severe as min to the sink; the others count as delivered.
type filtered struct {
	inner Sink
	min   Severity
}

func (f *filtered) Send(ctx context.Context, ev Event) error {
	if severityRank[ev.Alarm.Severity] < severityRank[f.min] {
		return nil
	}
	return f.inner.Send(ctx, ev)
}

// LoadChannels reads the channels file and builds the channels. A file that is not there means no channels. The file holds no secret (keys and
// tokens are other files, read here) but it must not be writable by others: it says where the alarms go.
func LoadChannels(path, hostname string) ([]Channel, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // an operator-configured path, checked below
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("alarm: the channels file: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || fi.Size() > 1<<20 {
		return nil, errors.New("alarm: the channels file must be a plain file that others cannot write, of a sane size")
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var cf ChannelsFile
	if err := dec.Decode(&cf); err != nil {
		return nil, fmt.Errorf("alarm: the channels file: %w", err)
	}
	if dec.More() {
		return nil, errors.New("alarm: the channels file holds more than one document")
	}
	if len(cf.Channels) > MaxChannels {
		return nil, fmt.Errorf("alarm: at most %d channels", MaxChannels)
	}
	seen := map[string]bool{}
	var out []Channel
	for _, c := range cf.Channels {
		if !channelNameRe.MatchString(c.Name) || seen[c.Name] {
			closeAll(out)
			return nil, fmt.Errorf("alarm: the channel name %q must be unique and match %s", c.Name, channelNameRe)
		}
		seen[c.Name] = true
		ch, err := c.build(hostname)
		if err != nil {
			closeAll(out)
			return nil, fmt.Errorf("alarm: channel %q: %w", c.Name, err)
		}
		out = append(out, ch)
	}
	return out, nil
}

func closeAll(cs []Channel) {
	for _, c := range cs {
		if c.Close != nil {
			c.Close()
		}
	}
}

func (c ChannelConfig) build(hostname string) (Channel, error) {
	min := Severity(c.MinSeverity)
	if c.MinSeverity == "" {
		min = Info
	}
	if _, ok := severityRank[min]; !ok {
		return Channel{}, fmt.Errorf("min_severity must be critical, major, minor, warning or info, not %q", c.MinSeverity)
	}
	var s Sink
	var closer func()
	switch c.Type {
	case "syslog":
		if c.URL != "" || c.SecretFile != "" || c.BearerFile != "" {
			return Channel{}, errors.New("url, secret_file and bearer_file belong to a webhook")
		}
		sl, err := NewSyslog(SyslogConfig{Addr: c.Addr, ServerName: c.ServerName, CAFile: c.CAFile, CertFile: c.CertFile, KeyFile: c.KeyFile, Hostname: hostname})
		if err != nil {
			return Channel{}, err
		}
		s, closer = sl, sl.Close
	case "webhook":
		if c.Addr != "" {
			return Channel{}, errors.New("addr belongs to syslog")
		}
		w, err := NewWebhook(WebhookConfig{URL: c.URL, ServerName: c.ServerName, CAFile: c.CAFile, CertFile: c.CertFile, KeyFile: c.KeyFile, SecretFile: c.SecretFile, BearerFile: c.BearerFile, Hostname: hostname})
		if err != nil {
			return Channel{}, err
		}
		s = w
	default:
		return Channel{}, fmt.Errorf("the type must be syslog or webhook, not %q", c.Type)
	}
	if min != Info {
		s = &filtered{inner: s, min: min}
	}
	return Channel{Name: c.Name, Sink: s, Close: closer}, nil
}
