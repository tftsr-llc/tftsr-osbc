// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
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
	// FileTypes are the media types of files, which cross up to MaxFileBytes each; both or neither.
	FileTypes    []string `json:"file_types,omitempty"`
	MaxFileBytes int64    `json:"max_file_bytes,omitempty"`
	// FileBytesPerSecond and FileBytesPerSecondAll pace files (0: the defaults).
	FileBytesPerSecond    int64 `json:"file_bytes_per_second,omitempty"`
	FileBytesPerSecondAll int64 `json:"file_bytes_per_second_all,omitempty"`
	// TLS is the secure side (MSRPS); nil: the relay carries plain MSRP only.
	TLS *ServiceTLS `json:"tls,omitempty"`
}

// ServiceTLS is what the sidecar needs for MSRPS. Its own certificate and key are the files ServiceCertFile and ServiceKeyFile next to the configuration
// (copies the apply makes: the sidecar has no right to /etc/osbc/tls, which holds every private key of the SBC).
type ServiceTLS struct {
	// Port is the port of the secure listener at each address of Listen.
	Port int `json:"port"`
	// MinVersion is "1.2" (the default) or "1.3".
	MinVersion string `json:"min_version,omitempty"`
	// Callers is the authority the certificate of a caller's side must chain to, and Trunks the authority of each trunk context, by its name.
	Callers ServiceAuthority   `json:"callers"`
	Trunks  []ServiceAuthority `json:"trunks,omitempty"`
}

// ServiceAuthority is one authority. The renderer writes CAFile, the file in /etc/osbc/tls; the apply puts the certificates themselves (public) in PEM and
// leaves CAFile out, and only that form is read by the sidecar.
type ServiceAuthority struct {
	Name   string `json:"name,omitempty"`
	CAFile string `json:"ca_file,omitempty"`
	PEM    string `json:"pem,omitempty"`
	// CRL is the file of the authority's revocation lists, as osbc-crl keeps it; the sidecar reads it as it is at each connection. None: not checked.
	CRL string `json:"crl,omitempty"`
}

// The names of the sidecar's copies of its certificate and key.
const (
	ServiceCertFile = "msrp-relay.crt"
	ServiceKeyFile  = "msrp-relay.key"
)

// maxAuthorities bounds the trunk contexts (the configuration has at most as many).
const maxAuthorities = config.MaxTLSContexts

// Bounds of the file.
const (
	maxServiceConfigBytes = 1 << 20 // the authorities are in it
	maxListenAddresses    = 64
	maxContentTypes       = 16
	maxSessionsLimit      = 100000
	maxMessageLimit       = 1 << 30
)

var crlFile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.pem$`)

var serviceMediaType = regexp.MustCompile(`^[a-z][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$`)

// Marshal is the document.
func (c ServiceConfig) Marshal() (string, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	return string(b) + "\n", err
}

// Validate checks every field of the installed form, the one the sidecar reads.
func (c ServiceConfig) Validate() error { return c.validate(true) }

// ValidateTemplate checks the form the renderer writes, which names the files of the authorities instead of carrying them.
func (c ServiceConfig) ValidateTemplate() error { return c.validate(false) }

func (c ServiceConfig) validate(installed bool) error {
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
	if (len(c.FileTypes) == 0) != (c.MaxFileBytes == 0) || c.MaxFileBytes < 0 || c.MaxFileBytes > maxMessageLimit {
		return errors.New("file_types and max_file_bytes come together, and max_file_bytes is in range")
	}
	if len(c.ContentTypes)+len(c.FileTypes) > maxContentTypes {
		return errors.New("too many types")
	}
	if !paceOK(c.FileBytesPerSecond) || !paceOK(c.FileBytesPerSecondAll) || (len(c.FileTypes) == 0 && (c.FileBytesPerSecond != 0 || c.FileBytesPerSecondAll != 0)) {
		return errors.New("the paces of files are 64 KiB to 1 GiB a second and come with file_types")
	}
	texts := c.ContentTypes
	if len(texts) == 0 {
		texts = DefaultConfig.ContentTypes
	}
	for _, t := range c.FileTypes {
		major, _, _ := strings.Cut(t, "/")
		if !serviceMediaType.MatchString(t) || slices.Contains(texts, t) || major == "message" || major == "multipart" || t == "application/sdp" {
			return fmt.Errorf("file_types: %q is not a plain media type of its own", t)
		}
	}
	return c.validateTLS(installed, ctl.Port(), seen)
}

func (c ServiceConfig) validateTLS(installed bool, control uint16, plain map[netip.AddrPort]bool) error {
	t := c.TLS
	if t == nil {
		return nil
	}
	if t.Port < 1024 || t.Port > 65535 || t.Port == int(control) {
		return errors.New("tls: port is out of range or the control port")
	}
	for a := range plain {
		if int(a.Port()) == t.Port {
			return errors.New("tls: port is the plain listener's")
		}
	}
	switch t.MinVersion {
	case "", "1.2", "1.3":
	default:
		return errors.New("tls: min_version must be 1.2 or 1.3")
	}
	authority := func(a ServiceAuthority) error {
		if p := a.CRL; p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p || !crlFile.MatchString(filepath.Base(p))) {
			return errors.New("tls: a revocation list file is not a file of the installer")
		}
		if installed {
			if a.CAFile != "" || !x509.NewCertPool().AppendCertsFromPEM([]byte(a.PEM)) {
				return errors.New("tls: an authority has no certificate, or names a file")
			}
			return nil
		}
		if a.PEM != "" || a.CAFile == "" {
			return errors.New("tls: an authority names no file, or carries certificates")
		}
		return nil
	}
	if t.Callers.Name != "" {
		return errors.New("tls: the callers' authority has no name")
	}
	if err := authority(t.Callers); err != nil {
		return err
	}
	if len(t.Trunks) > maxAuthorities {
		return errors.New("tls: too many trunk authorities")
	}
	names := map[string]bool{}
	for _, a := range t.Trunks {
		if !trunkTLSName.MatchString(a.Name) || names[a.Name] {
			return errors.New("tls: a trunk authority has no name of its own")
		}
		names[a.Name] = true
		if err := authority(a); err != nil {
			return err
		}
	}
	return nil
}

// SecureListen are the addresses of the secure listeners: every address of Listen, at the secure port. None without TLS.
func (c ServiceConfig) SecureListen() []string {
	if c.TLS == nil {
		return nil
	}
	var out []string
	for _, a := range c.Listen {
		if ap, err := netip.ParseAddrPort(a); err == nil {
			out = append(out, netip.AddrPortFrom(ap.Addr(), uint16(c.TLS.Port)).String()) //nolint:gosec // validated to be a port
		}
	}
	return out
}

// Load reads the certificate and key in dir and makes a pool of each authority: what the relay and its call interface take.
func (t *ServiceTLS) Load(dir string) (*TLSConfig, *x509.CertPool, map[string]*x509.CertPool, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, ServiceCertFile), filepath.Join(dir, ServiceKeyFile))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("tls: the relay's certificate and key: %w", err)
	}
	cfg := &TLSConfig{Certificate: cert}
	if t.MinVersion == "1.3" {
		cfg.MinVersion = tls.VersionTLS13
	}
	pool := func(a ServiceAuthority) (*x509.CertPool, error) {
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM([]byte(a.PEM)) {
			return nil, fmt.Errorf("tls: the authority %q holds no certificate", a.Name)
		}
		return p, nil
	}
	callers, err := pool(t.Callers)
	if err != nil {
		return nil, nil, nil, err
	}
	trunks := map[string]*x509.CertPool{}
	for _, a := range t.Trunks {
		if trunks[a.Name], err = pool(a); err != nil {
			return nil, nil, nil, err
		}
	}
	return cfg, callers, trunks, nil
}

// Revocations are the checks of the authorities that have a revocation list file.
type Revocations struct {
	// Callers checks the callers' side; nil without a list file. Trunks has a check for each trunk context that has one.
	Callers func([]*x509.Certificate) bool
	Trunks  map[string]func([]*x509.Certificate) bool
	files   []namedList
}

type namedList struct {
	context string
	file    *crl.ListFile
}

// Lists is what is held of each list, the trunks' in their order and then the callers'.
func (r Revocations) Lists(now time.Time) []ListState {
	var out []ListState
	for _, f := range r.files {
		loaded, why, next := f.file.State(now)
		out = append(out, ListState{Context: f.context, Loaded: loaded, Error: why, NextUpdate: next})
	}
	return out
}

// Revocations makes the checks; logf is told of each certificate refused and why a list file cannot be read.
func (t *ServiceTLS) Revocations(logf func(format string, args ...any)) Revocations {
	out := Revocations{Trunks: map[string]func([]*x509.Certificate) bool{}}
	check := func(a ServiceAuthority) func([]*x509.Certificate) bool {
		if a.CRL == "" {
			return nil
		}
		f := crl.NewListFile(a.CRL)
		f.Logf = logf
		out.files = append(out.files, namedList{strings.TrimSuffix(filepath.Base(a.CRL), ".pem"), f})
		return func(chain []*x509.Certificate) bool {
			if !f.Revoked(chain, time.Now()) {
				return false
			}
			logf("a peer was refused: its certificate (serial %s, issuer %q) is revoked by the list %s", chain[0].SerialNumber.Text(16), chain[0].Issuer.String(), a.CRL)
			return true
		}
	}
	for _, a := range t.Trunks {
		if c := check(a); c != nil {
			out.Trunks[a.Name] = c
		}
	}
	out.Callers = check(t.Callers)
	return out
}

// SocketDropIn is the drop-in of the socket unit that holds the relay's listening sockets: one for each service address. The relay is handed them and binds
// nothing itself, so no other local user can take a port in the moments the relay is not running. The document is valid (the addresses are plain IP literals).
func (c ServiceConfig) SocketDropIn() string {
	var b strings.Builder
	b.WriteString("[Socket]\n")
	for _, a := range append(append([]string(nil), c.Listen...), c.SecureListen()...) {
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

// paceOK says whether a pace of files is one the relay takes: none (the default), or 64 KiB to 1 GiB a second.
func paceOK(v int64) bool { return v == 0 || (v >= 64<<10 && v <= 1<<30) }
