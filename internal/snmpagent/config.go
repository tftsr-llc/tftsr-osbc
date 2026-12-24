// SPDX-License-Identifier: AGPL-3.0-only

package snmpagent

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

// Config is the file the agent reads: internal/render writes it from the section snmp of the configuration. It holds the passwords.
type Config struct {
	Listen []string `json:"listen"` // the addresses of this node on the management link
	// Shared is the management address of the pair, which only the active node has; "" when the agent is not to answer on it.
	Shared  string   `json:"shared,omitempty"`
	Port    int      `json:"port"`
	Sources []string `json:"allowed_sources"`
	Users   []User   `json:"users"`
	// Missing are the users of the configuration whose passwords this host does not have: they cannot ask, and the status names them.
	Missing  []string `json:"missing_users,omitempty"`
	Contact  string   `json:"contact,omitempty"`
	Location string   `json:"location,omitempty"`
}

// User is a user of the agent with their passwords.
type User struct {
	Name         string `json:"name"`
	Auth         string `json:"auth"`
	AuthPassword string `json:"auth_password"`
	PrivPassword string `json:"priv_password"`
}

// Marshal checks the configuration and gives the file.
func (c Config) Marshal() (string, error) {
	if err := c.check(); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	return string(b) + "\n", err
}

// ReadConfig reads the file, strictly.
func ReadConfig(path string) (Config, error) {
	var c Config
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0) //nolint:gosec // the path of the unit
	if err != nil {
		return c, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o027 != 0 {
		return c, errors.New("snmp: the configuration is not a plain file that others cannot read, nor its group write")
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(b) > 1<<20 {
		return c, errors.New("snmp: the configuration cannot be read or is too large")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, errors.New("snmp: the configuration is not in the form this service reads") // not the text of the error: it could quote a password
	}
	return c, c.check()
}

// Auths are the authentication protocols that are offered: SHA-2 only.
var Auths = []string{string(snmpv3.SHA256), string(snmpv3.SHA384), string(snmpv3.SHA512)}

func (c Config) check() error {
	if len(c.Listen) == 0 || len(c.Sources) == 0 || len(c.Users)+len(c.Missing) == 0 || c.Port < 1 || c.Port > 65535 {
		return errors.New("snmp: the configuration needs addresses, allowed sources, users and a port")
	}
	all := slices.Clone(c.Listen)
	if c.Shared != "" {
		all = append(all, c.Shared)
	}
	for _, a := range all {
		if x, err := netip.ParseAddr(a); err != nil || x.IsUnspecified() || x.IsMulticast() || x.Zone() != "" { // never every address of the host
			return fmt.Errorf("snmp: %q is not an address to listen on", a)
		}
	}
	for _, s := range c.Sources {
		if p, err := netip.ParsePrefix(s); err != nil || p.Bits() == 0 {
			return fmt.Errorf("snmp: %q is not an allowed source", s)
		}
	}
	for _, u := range c.Users {
		if err := u.Check(); err != nil {
			return err
		}
	}
	return nil
}

// Check says whether the agent can use the user. The passwords are in no error.
func (u User) Check() error {
	switch plain := func(p string) bool {
		return len(p) >= snmpv3.MinPasswordLen && len(p) <= 256 && utf8.ValidString(p) && strings.TrimSpace(p) == p && !strings.HasPrefix(p, "\ufeff") &&
			!strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f })
	}; {
	case u.Name == "" || !slices.Contains(Auths, u.Auth):
		return fmt.Errorf("snmp: the user %q needs a name and sha256, sha384 or sha512", u.Name)
	case !plain(u.AuthPassword) || !plain(u.PrivPassword) || u.AuthPassword == u.PrivPassword:
		return fmt.Errorf("snmp: the user %q needs two different passwords of %d to 256 characters on one line, without a space at an end", u.Name, snmpv3.MinPasswordLen)
	}
	return nil
}

// engineState is what of the engine lasts over a restart (RFC 3414, 2.2): its ID, and how often it started.
type engineState struct {
	EngineID string `json:"engine_id"`
	Boots    uint32 `json:"boots"`
	// Machine is a hash of the ID of the machine the engine is on.
	Machine string `json:"machine,omitempty"`
}

// startEngine reads the state, counts this start and writes it to the disk before the engine says anything. A state that is lost or damaged makes a new engine with a
// new ID: with the old ID and a smaller count, messages recorded before would be fresh again. So does a state that came from another machine (machine is "" when that is
// not known). A machine that is set back to an earlier state of its own cannot be told from one that was not. said is "" or what the log is to say.
func startEngine(path, machine string) (id []byte, boots uint32, said string, err error) {
	var st engineState
	switch rerr := readJSON(path, &st); {
	case errors.Is(rerr, os.ErrNotExist):
	case rerr != nil:
		st, said = engineState{}, "the state of the engine cannot be used, so there is a new engine ID: "+rerr.Error()
	case machine != "" && st.Machine != "" && st.Machine != machine:
		st, said = engineState{}, "the state of the engine is from another machine, so there is a new engine ID"
	}
	id, derr := hex.DecodeString(st.EngineID)
	if derr != nil || len(id) < 5 || len(id) > 32 || id[0]&0x80 == 0 || st.Boots == 0 || st.Boots >= 1<<31-2 {
		if st.EngineID != "" && said == "" {
			said = "the state of the engine is damaged or its count of starts is at the end, so there is a new engine ID"
		}
		if id, err = snmpv3.NewEngineID(pen.Number); err != nil {
			return nil, 0, "", err
		}
		st.Boots = 0
	}
	if machine == "" {
		machine = st.Machine
	}
	st = engineState{EngineID: hex.EncodeToString(id), Boots: st.Boots + 1, Machine: machine}
	if err := writeJSON(path, st, 0o600, true); err != nil {
		return nil, 0, "", fmt.Errorf("snmp: the count of the starts cannot be kept: %w", err)
	}
	return id, st.Boots, said, nil
}
