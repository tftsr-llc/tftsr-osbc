// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

// Channel is a destination of alarms by its name.
type Channel struct {
	Name string
	Sink Sink
	// Metrics, when set, takes the metrics of the SBC as line protocol every MetricsEvery (an InfluxDB channel that was asked to).
	Metrics      func(ctx context.Context, body []byte) error
	MetricsEvery time.Duration
	// MetricsFormat says which encoding the metrics are given in: "influx" (line protocol) or "otlp" (the JSON of an OTLP metrics request).
	MetricsFormat string
	// Heartbeat is the sink the heartbeat goes to (the channel without its severity floor), sent every HeartbeatEvery when that is not zero.
	Heartbeat      Sink
	HeartbeatEvery time.Duration
	// Close drops what the channel holds (a connection).
	Close func()
}

// ChannelConfig is one entry of the channels file. The fields of a type are refused on another.
type ChannelConfig struct {
	Name string `json:"name"`
	Type string `json:"type"` // syslog, webhook, influxdb, otlp, snmpv3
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
	// influxdb (url, ca_file and so on as for a webhook)
	Org       string `json:"org,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	TokenFile string `json:"token_file,omitempty"`
	// snmpv3 (addr as for syslog): who sends, how it signs and hides what it sends
	Notify           string `json:"notify,omitempty"` // trap (the default) or inform (the receiver confirms)
	User             string `json:"user,omitempty"`
	Auth             string `json:"auth,omitempty"` // sha1, sha224, sha256, sha384, sha512
	AuthPasswordFile string `json:"auth_password_file,omitempty"`
	Priv             string `json:"priv,omitempty"` // aes128 (the default) or none
	PrivPasswordFile string `json:"priv_password_file,omitempty"`
	EngineID         string `json:"engine_id,omitempty"` // hex; made at the first start when absent
	Enterprise       string `json:"enterprise,omitempty"`
	ContextName      string `json:"context_name,omitempty"`
	// HeartbeatSeconds overrides the file's interval for this channel (0 turns it off).
	HeartbeatSeconds *int `json:"heartbeat_seconds,omitempty"`
	// MetricsEverySeconds, for influxdb and otlp, writes the metrics of the SBC ([MONITORING.md]) too, this often (10 to 3600; 0 is not at all).
	MetricsEverySeconds int `json:"metrics_every_seconds,omitempty"`
}

// ChannelsFile is the file that says where alarms go.
type ChannelsFile struct {
	// HeartbeatSeconds is how often every channel is sent a heartbeat (30 to 86400; 0 or absent is never); a channel may say its own.
	HeartbeatSeconds int             `json:"heartbeat_seconds,omitempty"`
	Channels         []ChannelConfig `json:"channels"`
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
func LoadChannels(path, hostname, version, stateDir string) ([]Channel, error) {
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
	if err := checkHeartbeat(cf.HeartbeatSeconds); err != nil {
		return nil, fmt.Errorf("alarm: the channels file: %w", err)
	}
	seen := map[string]bool{}
	var out []Channel
	for _, c := range cf.Channels {
		if !channelNameRe.MatchString(c.Name) || seen[c.Name] {
			closeAll(out)
			return nil, fmt.Errorf("alarm: the channel name %q must be unique and match %s", c.Name, channelNameRe)
		}
		seen[c.Name] = true
		if c.HeartbeatSeconds != nil { // before the channel is built, which may write its engine state
			if err := checkHeartbeat(*c.HeartbeatSeconds); err != nil {
				closeAll(out)
				return nil, fmt.Errorf("alarm: channel %q: %w", c.Name, err)
			}
		}
		ch, err := c.build(hostname, version, stateDir)
		if err != nil {
			closeAll(out)
			return nil, fmt.Errorf("alarm: channel %q: %w", c.Name, err)
		}
		hb := cf.HeartbeatSeconds
		if c.HeartbeatSeconds != nil {
			hb = *c.HeartbeatSeconds
		}
		ch.attach(hb)
		out = append(out, ch)
	}
	return out, nil
}

func checkHeartbeat(s int) error {
	if s != 0 && (s < alarmMinHeartbeat || s > MaxHeartbeat) {
		return fmt.Errorf("heartbeat_seconds is 0 (none) or %d to %d", alarmMinHeartbeat, MaxHeartbeat)
	}
	return nil
}

const alarmMinHeartbeat = MinHeartbeat

// attach shares the channel's sink between the alarms and the heartbeat: the alarms go through the severity floor, the heartbeat does not, and both
// take turns on the connection.
func (c *Channel) attach(heartbeatSeconds int) {
	raw, min := c.Sink, Info
	if f, ok := raw.(*filtered); ok {
		raw, min = f.inner, f.min
	}
	c.Sink, c.Heartbeat = wrapSink(raw, min)
	c.HeartbeatEvery = time.Duration(heartbeatSeconds) * time.Second
}

func closeAll(cs []Channel) {
	for _, c := range cs {
		if c.Close != nil {
			c.Close()
		}
	}
}

func (c ChannelConfig) build(hostname, version, stateDir string) (Channel, error) {
	min := Severity(c.MinSeverity)
	if c.MinSeverity == "" {
		min = Info
	}
	if _, ok := severityRank[min]; !ok {
		return Channel{}, fmt.Errorf("min_severity must be critical, major, minor, warning or info, not %q", c.MinSeverity)
	}
	if err := c.checkFields(); err != nil {
		return Channel{}, err
	}
	var s Sink
	var closer func()
	switch c.Type {
	case "syslog":
		sl, err := NewSyslog(SyslogConfig{Addr: c.Addr, ServerName: c.ServerName, CAFile: c.CAFile, CertFile: c.CertFile, KeyFile: c.KeyFile, Hostname: hostname})
		if err != nil {
			return Channel{}, err
		}
		s, closer = sl, sl.Close
	case "influxdb":
		if c.MetricsEverySeconds != 0 && (c.MetricsEverySeconds < 10 || c.MetricsEverySeconds > 3600) {
			return Channel{}, errors.New("metrics_every_seconds is 0 (no metrics) or 10 to 3600")
		}
		in, err := NewInflux(InfluxConfig{URL: c.URL, Org: c.Org, Bucket: c.Bucket, TokenFile: c.TokenFile, ServerName: c.ServerName, CAFile: c.CAFile, CertFile: c.CertFile, KeyFile: c.KeyFile, Hostname: hostname})
		if err != nil {
			return Channel{}, err
		}
		s = in
		if min != Info {
			s = &filtered{inner: in, min: min}
		}
		ch := Channel{Name: c.Name, Sink: s}
		if c.MetricsEverySeconds > 0 {
			ch.Metrics, ch.MetricsEvery, ch.MetricsFormat = in.WriteLines, time.Duration(c.MetricsEverySeconds)*time.Second, "influx"
		}
		return ch, nil
	case "snmpv3":
		priv := true
		switch c.Priv {
		case "", "aes128":
		case "none":
			priv = false
		default:
			return Channel{}, errors.New("priv must be aes128 (the default) or none: authenticated without encryption")
		}
		inform := false
		switch c.Notify {
		case "", "trap":
		case "inform":
			inform = true
		default:
			return Channel{}, errors.New("notify must be trap (the default) or inform")
		}
		var id []byte
		if c.EngineID != "" {
			var err error
			if id, err = hex.DecodeString(c.EngineID); err != nil {
				return Channel{}, errors.New("engine_id is hexadecimal")
			}
		}
		sn, err := NewSNMP(SNMPConfig{Addr: c.Addr, User: c.User, Auth: snmpv3.Auth(c.Auth), AuthPassFile: c.AuthPasswordFile, Priv: priv, PrivPassFile: c.PrivPasswordFile,
			EngineID: id, Enterprise: c.Enterprise, Context: c.ContextName, Inform: inform, StateFile: filepath.Join(stateDir, "snmpv3-"+c.Name+".json"), Name: c.Name}, hostname)
		if err != nil {
			return Channel{}, err
		}
		s = sn
		if min != Info {
			s = &filtered{inner: sn, min: min}
		}
		return Channel{Name: c.Name, Sink: s}, nil
	case "otlp":
		if c.MetricsEverySeconds != 0 && (c.MetricsEverySeconds < 10 || c.MetricsEverySeconds > 3600) {
			return Channel{}, errors.New("metrics_every_seconds is 0 (no metrics) or 10 to 3600")
		}
		o, err := NewOTLP(OTLPConfig{URL: c.URL, ServerName: c.ServerName, CAFile: c.CAFile, CertFile: c.CertFile, KeyFile: c.KeyFile, BearerFile: c.BearerFile, Hostname: hostname, Version: version})
		if err != nil {
			return Channel{}, err
		}
		s = o
		if min != Info {
			s = &filtered{inner: o, min: min}
		}
		ch := Channel{Name: c.Name, Sink: s}
		if c.MetricsEverySeconds > 0 {
			ch.Metrics, ch.MetricsEvery, ch.MetricsFormat = o.WriteMetrics, time.Duration(c.MetricsEverySeconds)*time.Second, "otlp"
		}
		return ch, nil
	case "webhook":
		w, err := NewWebhook(WebhookConfig{URL: c.URL, ServerName: c.ServerName, CAFile: c.CAFile, CertFile: c.CertFile, KeyFile: c.KeyFile, SecretFile: c.SecretFile, BearerFile: c.BearerFile, Hostname: hostname})
		if err != nil {
			return Channel{}, err
		}
		s = w
	default:
		return Channel{}, fmt.Errorf("the type must be syslog, webhook, influxdb, otlp or snmpv3, not %q", c.Type)
	}
	if min != Info {
		s = &filtered{inner: s, min: min}
	}
	return Channel{Name: c.Name, Sink: s, Close: closer}, nil
}

// fieldsSet names the settings that are given (not empty, not zero), by their name in the file.
func (c ChannelConfig) fieldsSet() []string {
	var out []string
	for name, set := range map[string]bool{
		"min_severity": c.MinSeverity != "", "addr": c.Addr != "", "server_name": c.ServerName != "", "ca_file": c.CAFile != "", "cert_file": c.CertFile != "", "key_file": c.KeyFile != "",
		"url": c.URL != "", "secret_file": c.SecretFile != "", "bearer_file": c.BearerFile != "", "org": c.Org != "", "bucket": c.Bucket != "", "token_file": c.TokenFile != "",
		"user": c.User != "", "notify": c.Notify != "", "auth": c.Auth != "", "auth_password_file": c.AuthPasswordFile != "", "priv": c.Priv != "", "priv_password_file": c.PrivPasswordFile != "",
		"engine_id": c.EngineID != "", "enterprise": c.Enterprise != "", "context_name": c.ContextName != "", "metrics_every_seconds": c.MetricsEverySeconds != 0, "heartbeat_seconds": c.HeartbeatSeconds != nil,
	} {
		if set {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

var tlsFields = []string{"server_name", "ca_file", "cert_file", "key_file"}

// allowedFields are the settings each type takes besides name and type: any other that is given is a mistake (an operator who meant one type and
// wrote the settings of another would get a channel that goes somewhere else than meant), and is refused.
var allowedFields = map[string][]string{
	"syslog":   append([]string{"min_severity", "heartbeat_seconds", "addr"}, tlsFields...),
	"webhook":  append([]string{"min_severity", "heartbeat_seconds", "url", "secret_file", "bearer_file"}, tlsFields...),
	"influxdb": append([]string{"min_severity", "heartbeat_seconds", "url", "org", "bucket", "token_file", "metrics_every_seconds"}, tlsFields...),
	"otlp":     append([]string{"min_severity", "heartbeat_seconds", "url", "bearer_file", "metrics_every_seconds"}, tlsFields...),
	"snmpv3":   {"min_severity", "heartbeat_seconds", "addr", "notify", "user", "auth", "auth_password_file", "priv", "priv_password_file", "engine_id", "enterprise", "context_name"},
}

func (c ChannelConfig) checkFields() error {
	allowed, ok := allowedFields[c.Type]
	if !ok {
		return nil // an unknown type is refused where it is switched on
	}
	ok2 := map[string]bool{}
	for _, f := range allowed {
		ok2[f] = true
	}
	for _, f := range c.fieldsSet() {
		if !ok2[f] {
			return fmt.Errorf("%s does not belong to a channel of the type %s", f, c.Type)
		}
	}
	return nil
}
