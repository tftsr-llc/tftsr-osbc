// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// ServiceConfig is the configuration file of the sidecar (osbc-msrp -config): what the configuration of the SBC makes of its msrp section. The renderer
// writes it and the sidecar reads it, so that the two cannot disagree on the shape. It holds no secret.
type ServiceConfig struct {
	// Control is the loopback address of the control interface.
	Control string `json:"control"`
	// Listen are the addresses the peers connect to (service addresses of the SBC), each an IP address and a port.
	Listen []string `json:"listen"`
	// MaxSessions is the most sessions at once; 0 is the relay's default.
	MaxSessions int `json:"max_sessions,omitempty"`
	// MaxMessageBytes is the most bytes of one message; 0 is the relay's default.
	MaxMessageBytes int64 `json:"max_message_bytes,omitempty"`
	// ContentTypes are the media types that cross; none is the relay's default.
	ContentTypes []string `json:"content_types,omitempty"`
}

// Bounds of the file.
const (
	maxServiceConfigBytes = 64 << 10
	maxListenAddresses    = 64
	maxContentTypes       = 16
	maxSessionsLimit      = 100000
	maxMessageLimit       = 1 << 30
)

var serviceMediaType = regexp.MustCompile(`^[a-z][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$`)

// Marshal is the document.
func (c ServiceConfig) Marshal() (string, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	return string(b) + "\n", err
}

// Validate checks every field.
func (c ServiceConfig) Validate() error {
	// the control address is the one the socket unit holds and the guard table names
	ctl, err := netip.ParseAddrPort(c.Control)
	if err != nil || c.Control != config.MSRPControl {
		return fmt.Errorf("control must be %s", config.MSRPControl)
	}
	if n := len(c.Listen); n == 0 || n > maxListenAddresses {
		return fmt.Errorf("listen needs 1 to %d addresses", maxListenAddresses)
	}
	seen := map[netip.AddrPort]bool{}
	for _, a := range c.Listen {
		ap, err := netip.ParseAddrPort(a)
		if err != nil || ap.Port() == 0 || ap.String() != a {
			return fmt.Errorf("listen: %q is not an IP address and a port in its plain form", a)
		}
		if ap.Addr().IsUnspecified() || ap.Addr().IsLoopback() || ap.Addr().IsMulticast() || ap.Addr().Zone() != "" || ap.Port() == ctl.Port() {
			return fmt.Errorf("listen: %q is not a service address and port", a)
		}
		if seen[ap] {
			return fmt.Errorf("listen: %q is listed twice", a)
		}
		seen[ap] = true
	}
	if c.MaxSessions < 0 || c.MaxSessions > maxSessionsLimit {
		return errors.New("max_sessions is out of range")
	}
	if c.MaxMessageBytes < 0 || c.MaxMessageBytes > maxMessageLimit {
		return errors.New("max_message_bytes is out of range")
	}
	if len(c.ContentTypes) > maxContentTypes {
		return errors.New("too many content_types")
	}
	for _, t := range c.ContentTypes {
		if !serviceMediaType.MatchString(t) {
			return fmt.Errorf("content_types: %q is not a plain media type", t)
		}
	}
	return nil
}

// SocketDropIn is the drop-in of the socket unit that holds the relay's listening sockets: one for each service address. The relay is handed them and binds
// nothing itself, so no other local user can take a port in the moments the relay is not running. The document is valid (the addresses are plain IP literals).
func (c ServiceConfig) SocketDropIn() string {
	var b strings.Builder
	b.WriteString("[Socket]\n")
	for _, a := range c.Listen {
		b.WriteString("ListenStream=" + a + "\n")
	}
	b.WriteString("FreeBind=yes\n")
	return b.String()
}

// ParseServiceConfig reads one document as strictly as the SBC's own configuration is read (no unknown field, no key twice, no trailing data, a bounded
// size) and validates it.
func ParseServiceConfig(r io.Reader) (ServiceConfig, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxServiceConfigBytes+1))
	if err != nil {
		return ServiceConfig{}, err
	}
	if len(raw) > maxServiceConfigBytes {
		return ServiceConfig{}, errors.New("the document is too large")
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
		return ServiceConfig{}, errors.New("data after the document")
	}
	return c, c.Validate()
}
