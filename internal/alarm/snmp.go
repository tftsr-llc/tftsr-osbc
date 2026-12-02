// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

// SNMPConfig says where alarm events go as SNMPv3 notifications: a trap receiver at an address (UDP), with the security of the User-based Security
// Model: always authenticated (HMAC-SHA), encrypted (AES-128) unless Priv is false. The passwords are read from files only their owner can read.
// A trap is sent by its authoritative engine, so the receiver must be set up with this engine's ID and the user's keys (docs/ALARMS.md).
type SNMPConfig struct {
	Addr         string
	User         string
	Auth         snmpv3.Auth
	AuthPassFile string
	Priv         bool
	PrivPassFile string
	EngineID     []byte // when empty, the one kept in the state file (made at the first start)
	Enterprise   string // default 1.3.6.1.4.1.32473 (reserved for documentation: register your own enterprise number)
	Context      string
	StateFile    string // the engine ID and the count of boots, kept across restarts
	Name         string // the channel's name, for the messages
	Inform       bool   // confirmed notifications (INFORM): the receiver is the authoritative engine, answers, and is learned by discovery
}

// SNMP is the channel to a trap receiver.
type SNMP struct {
	addr    string
	sender  *snmpv3.Sender
	ent     string
	host    string
	engine  []byte
	started time.Time
	client  *snmpv3.Client // INFORM channels; the sender is for traps
}

// DefaultEnterprise is the OID under which the notifications are defined when none is configured: the enterprise number RFC 5612 reserves for
// documentation. A site that wants its own tree asks IANA for an enterprise number and sets it.
const DefaultEnterprise = "1.3.6.1.4.1.32473"

type engineState struct {
	EngineID string `json:"engine_id"`
	Boots    uint32 `json:"boots"`
}

// NewSNMP checks the configuration, keeps the engine state (a new engine ID is made at the first start; the count of boots goes up at every
// start, so that the receiver does not take a restarted engine for a replay) and builds the sender.
func NewSNMP(cfg SNMPConfig, hostname string) (*SNMP, error) {
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("alarm: the trap receiver's address must be host:port, not %q", cfg.Addr)
	}
	if cfg.AuthPassFile == "" {
		return nil, errors.New("alarm: an SNMPv3 channel needs an authentication password file (there is no message without authentication)")
	}
	ap, err := readSecret(cfg.AuthPassFile)
	if err != nil {
		return nil, fmt.Errorf("alarm: the authentication password: %w", err)
	}
	var pp []byte
	if cfg.Priv {
		if cfg.PrivPassFile == "" {
			return nil, errors.New("alarm: encrypted notifications need a privacy password file")
		}
		if pp, err = readSecret(cfg.PrivPassFile); err != nil {
			return nil, fmt.Errorf("alarm: the privacy password: %w", err)
		}
	} else if cfg.PrivPassFile != "" {
		return nil, errors.New("alarm: a privacy password file is for priv aes128")
	}
	if cfg.Enterprise == "" {
		cfg.Enterprise = DefaultEnterprise
	}
	if !cfg.Inform && cfg.StateFile == "" {
		return nil, errors.New("alarm: an SNMPv3 channel needs a state file")
	}
	if bytes.Equal(ap, pp) {
		return nil, errors.New("alarm: the authentication and privacy passwords must differ (the privacy key would be the front of the authentication key)")
	}
	if cfg.Inform {
		if err := snmpv3.ValidOID(cfg.Enterprise); err != nil {
			return nil, fmt.Errorf("alarm: the enterprise OID: %w", err)
		}
		if len(cfg.EngineID) > 0 {
			return nil, errors.New("alarm: engine_id is for traps: with inform the receiver's engine ID is learned from the receiver")
		}
		cl, err := snmpv3.NewClient(snmpv3.ClientConfig{User: cfg.User, Auth: cfg.Auth, AuthPass: ap, Priv: cfg.Priv, PrivPass: pp, Start: time.Now(), Context: cfg.Context})
		if err != nil {
			return nil, err
		}
		if hostname == "" {
			hostname, _ = os.Hostname()
		}
		return &SNMP{addr: cfg.Addr, client: cl, ent: cfg.Enterprise, host: hostname, started: time.Now()}, nil
	}
	st, err := loadEngine(cfg.StateFile, cfg.EngineID, cfg.Enterprise)
	if err != nil {
		return nil, err
	}
	id, _ := hex.DecodeString(st.EngineID)
	start := time.Now()
	sender, err := snmpv3.New(snmpv3.Config{EngineID: id, User: cfg.User, Auth: cfg.Auth, AuthPass: ap, Priv: cfg.Priv, PrivPass: pp, Boots: st.Boots, Start: start, Enterprise: cfg.Enterprise, Context: cfg.Context})
	if err != nil {
		return nil, err
	}
	// only now, with everything checked, is the new count of boots kept: a configuration that is refused must not use up a boot or leave a bad engine ID
	// in the state file
	if err := st.save(cfg.StateFile); err != nil {
		return nil, err
	}
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	return &SNMP{addr: cfg.Addr, sender: sender, ent: cfg.Enterprise, host: hostname, engine: id, started: start}, nil
}

// EngineID is the engine ID of this sender, which the receiver is configured with.
func (s *SNMP) EngineID() []byte { return append([]byte(nil), s.engine...) }

// loadEngine reads the state file (a regular file only its owner can read; a link or a pipe is refused) and counts one more boot (the caller keeps it).
// The engine ID comes from the configuration when given, else from the file, else a new one is made (RFC 3411: the enterprise number with its first
// bit set, a format byte of 5 for octets an administrator assigns, and eight random octets).
func loadEngine(path string, configured []byte, enterprise string) (engineState, error) {
	var st engineState
	b, err := readStateFile(path)
	switch {
	case err == nil:
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&st); err != nil {
			return st, fmt.Errorf("alarm: the SNMP engine state is damaged: %w", err)
		}
		if _, err := hex.DecodeString(st.EngineID); err != nil || st.Boots >= 1<<31-2 {
			return st, errors.New("alarm: the SNMP engine state is damaged")
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return st, fmt.Errorf("alarm: the SNMP engine state: %w", err)
	}
	if len(configured) > 0 {
		st.EngineID = hex.EncodeToString(configured)
	}
	if st.EngineID == "" {
		id, err := newEngineID(enterprise)
		if err != nil {
			return st, err
		}
		st.EngineID = hex.EncodeToString(id)
	}
	st.Boots++
	return st, nil
}

// save writes the state.
func (st engineState) save(path string) error {
	out, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, out)
}

func newEngineID(enterprise string) ([]byte, error) {
	// the enterprise number is the arc after 1.3.6.1.4.1; the documentation number when the OID is some other
	num := uint32(32473)
	if rest, ok := strings.CutPrefix(enterprise, "1.3.6.1.4.1."); ok {
		first, _, _ := strings.Cut(rest, ".")
		var n uint32
		if _, err := fmt.Sscanf(first, "%d", &n); err == nil && n > 0 {
			num = n
		}
	}
	id := []byte{0x80 | byte(num>>24&0xff), byte(num >> 16 & 0xff), byte(num >> 8 & 0xff), byte(num & 0xff), 5}
	r := make([]byte, 8)
	if _, err := rand.Read(r); err != nil {
		return nil, err
	}
	return append(id, r...), nil
}

func readStateFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // the channel's own state file, checked below
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || fi.Size() > 4096 {
		return nil, errors.New("not a plain file that only its owner can read, of a sane size")
	}
	return io.ReadAll(io.LimitReader(f, 4097))
}

func writeFileAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".snmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// The notifications and their objects, under <enterprise>.10 (docs/OSBC-ALARM-MIB.txt).
var trapNumber = map[string]int{"raised": 1, "cleared": 2, "acked": 3, "repeated": 4, "heartbeat": 5}

// Send sends the notification. A trap is not acknowledged: a send that did not fail is a delivery as far as the SBC can tell, and a trap lost on
// the way is lost (delivery over UDP, which SNMP notifications use, is at most once; an alarm that must not be missed should also go to a channel
// with an acknowledgement, or be sent as an INFORM). An INFORM is sent again until the receiver confirms it, and fails when it does not.
func (s *SNMP) Send(ctx context.Context, ev Event) error {
	n, ok := trapNumber[ev.Kind]
	if !ok {
		return fmt.Errorf("an event of the kind %q has no notification", ev.Kind)
	}
	a := ev.Alarm
	base := s.ent + ".10"
	seq := uint32(0xffffffff) // an alarm number beyond what a Gauge32 holds (never in practice) is shown as the largest
	if a.Seq <= 0xffffffff {
		seq = uint32(a.Seq & 0xffffffff)
	}
	binds := []snmpv3.VarBind{
		{OID: base + ".1.1", Value: snmpv3.String(clip255(a.ID))},
		{OID: base + ".1.2", Value: snmpv3.String(clip255(a.Key))},
		{OID: base + ".1.3", Value: snmpv3.String(string(a.Severity))},
		{OID: base + ".1.4", Value: snmpv3.Unsigned(seq)},
		{OID: base + ".1.5", Value: snmpv3.String(clip255(a.Title))},
		{OID: base + ".1.6", Value: snmpv3.String(clip255(a.Detail))},
		{OID: base + ".1.7", Value: snmpv3.String(clip255(s.host))},
		{OID: base + ".1.8", Value: snmpv3.String(clip255(a.AckedBy))},
	}
	oid := fmt.Sprintf("%s.0.%d", base, n)
	if s.client != nil {
		return informError(s.client.Inform(ctx, s.addr, oid, binds))
	}
	msg, err := s.sender.Trap(time.Now(), oid, binds)
	if err != nil {
		return err
	}
	var d net.Dialer
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(dctx, "udp", s.addr)
	if err != nil {
		return fmt.Errorf("reaching the trap receiver: %w", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(msg); err != nil {
		return fmt.Errorf("sending the trap: %w", err)
	}
	return nil
}

// informError says an error status in the receiver's answer is the receiver refusing this event (the same event would get the same answer), as a
// webhook's 422 is; no answer, a report about the keys and the like say nothing about the event.
func informError(err error) error {
	var re *snmpv3.ResponseError
	if errors.As(err, &re) {
		return &Rejected{Who: "the trap receiver", Status: int(re.Status)}
	}
	return err
}

// clip255 cuts a text to the 255 octets of an SnmpAdminString, at a character boundary.
func clip255(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD") // text that is not UTF-8 is made so: an SnmpAdminString is UTF-8
	if len(s) <= 255 {
		return s
	}
	end := 255
	for end > 0 && !utf8.RuneStart(s[end]) { // not in the middle of a character
		end--
	}
	return s[:end]
}
