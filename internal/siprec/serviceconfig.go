// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// ServiceConfig is the file the recording service reads (written by the SBC from the siprec section).
type ServiceConfig struct {
	Servers        []string `json:"servers"`
	Mode           string   `json:"mode,omitempty"`
	Parallel       int      `json:"parallel,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	// Control is the loopback address of the control interface.
	Control string `json:"control"`
	// NG is the loopback address of the media relay's control socket.
	NG string `json:"ng"`
	// Lookup is the unix socket of the lookup helper (osbc-dialog).
	Lookup string `json:"lookup"`
	// Local is the address the service sends from (a service address of the SBC, port 0), and FromURI the SBC's URI in an INVITE.
	Local   string `json:"local"`
	FromURI string `json:"from_uri"`
	// Status is where the counters are published for the management service.
	Status string `json:"status,omitempty"`
	// Transport is udp (the default), tcp or tls. For tls the files are the service's own copies (in config.SIPRECDir) of the authorities that vouch for the
	// recording servers and, if there is one, the certificate and key the SBC presents.
	Transport string `json:"transport,omitempty"`
	CAFile    string `json:"ca_file,omitempty"`
	CertFile  string `json:"cert_file,omitempty"`
	KeyFile   string `json:"key_file,omitempty"`
	// MaxRecordings is the most recordings of calls that are not emergency calls at once (0: no limit).
	MaxRecordings int `json:"max_recordings,omitempty"`
	// Pair is whether this SBC is one of a pair: the relay may then hold sessions it restored from the session database (Subscriber).
	Pair bool `json:"pair,omitempty"`
}

const maxServiceConfigBytes = 64 << 10

// Marshal is the document.
func (c ServiceConfig) Marshal() (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	return string(b) + "\n", err
}

func loopbackAddr(a string) bool {
	ap, err := netip.ParseAddrPort(a)
	return err == nil && ap.Addr().IsLoopback() && ap.Port() != 0
}

// Validate checks the file's values.
func (c ServiceConfig) Validate() error {
	if err := (config.SIPREC{Servers: c.Servers, Mode: c.Mode, Parallel: c.Parallel, TimeoutSeconds: c.TimeoutSeconds, Transport: c.Transport}).Check(); err != nil {
		return err
	}
	if !loopbackAddr(c.Control) || !loopbackAddr(c.NG) {
		return errors.New("siprec: the control address and the relay's address are loopback addresses with a port")
	}
	if !filepath.IsAbs(c.Lookup) || c.Status != "" && !filepath.IsAbs(c.Status) {
		return errors.New("siprec: the lookup socket and the status file are absolute paths")
	}
	if _, port, err := net.SplitHostPort(c.Local); err != nil || port != "0" {
		return errors.New("siprec: local is an address with port 0")
	}
	if !safe(c.FromURI) {
		return errors.New("siprec: the From URI is empty or has characters a header cannot carry")
	}
	if err := c.checkTransport(); err != nil {
		return err
	}
	if c.MaxRecordings < 0 {
		return errors.New("siprec: max_recordings is not negative")
	}
	return nil
}

// ParseServiceConfig reads one document as strictly as the SBC's own configuration is read (no unknown field, no key twice, no trailing data, a bounded
// size) and validates it.
func ParseServiceConfig(r io.Reader) (ServiceConfig, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxServiceConfigBytes+1))
	if err != nil {
		return ServiceConfig{}, err
	}
	if len(raw) > maxServiceConfigBytes {
		return ServiceConfig{}, errors.New("siprec: the document is too large")
	}
	if err := config.CheckKeys(raw); err != nil {
		return ServiceConfig{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c ServiceConfig
	if err := dec.Decode(&c); err != nil {
		return ServiceConfig{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ServiceConfig{}, errors.New("siprec: data after the document")
	}
	if err := c.Validate(); err != nil {
		return ServiceConfig{}, fmt.Errorf("siprec: %w", err)
	}
	return c, nil
}

// checkTransport holds the files of a tls transport to the service's own folder, and allows none with another transport.
func (c ServiceConfig) checkTransport() error {
	switch c.Transport {
	case "", "udp", "tcp":
		if c.CAFile != "" || c.CertFile != "" || c.KeyFile != "" {
			return errors.New("siprec: the files of a TLS context are for the tls transport only")
		}
		return nil
	case "tls":
	default:
		return errors.New("siprec: the transport is udp, tcp or tls")
	}
	if c.CAFile == "" {
		return errors.New("siprec: the tls transport needs the authorities that vouch for the recording servers")
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return errors.New("siprec: the certificate and the key are both set or neither")
	}
	for _, p := range []string{c.CAFile, c.CertFile, c.KeyFile} {
		if p != "" && (!filepath.IsAbs(p) || filepath.Dir(p) != config.SIPRECDir || filepath.Clean(p) != p) {
			return errors.New("siprec: the files of the TLS context are in " + config.SIPRECDir)
		}
	}
	return nil
}
