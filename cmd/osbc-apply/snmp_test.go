// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestSNMPPasswordsAreReadAndLeftOutWhenTheyCannotBe(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, config.SNMPKeyDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.secret"), []byte("pass word one\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "a.secret"), filepath.Join(dir, "link.secret")); err != nil {
		t.Fatal(err)
	}
	c := config.Config{SNMP: &config.SNMP{Users: []config.SNMPUser{{Name: "nms", AuthPasswordFile: config.SNMPKeyDir + "a.secret", PrivPasswordFile: config.SNMPKeyDir + "missing.secret"}, {Name: "b", AuthPasswordFile: config.SNMPKeyDir + "link.secret", PrivPasswordFile: config.SNMPKeyDir + "missing.secret"}}}}
	var log bytes.Buffer
	got := snmpPasswords(root, c, &log)
	if len(got) != 1 || got[config.SNMPKeyDir+"a.secret"] != "pass word one" {
		t.Errorf("%d passwords", len(got))
	}
	if strings.Contains(log.String(), "pass word") || strings.Count(log.String(), "cannot be read") != 3 {
		t.Errorf("the log: %s", log.String())
	}
	if snmpPasswords(root, config.Config{}, &log) != nil {
		t.Error("no section, no passwords")
	}
}

type snmpOnly struct {
	applies, snmp int
	err           error
}

func (a *snmpOnly) Apply(config.Config) error     { a.applies++; return a.err }
func (a *snmpOnly) ApplySNMP(config.Config) error { a.snmp++; return a.err }

// The agent alone restarts no service of the calls: it neither waits for the interval between two applies nor starts it.
func TestTheAgentAloneIsNotLimited(t *testing.T) {
	in := &snmpOnly{}
	now := time.Unix(1000, 0)
	l := &limiter{inner: in, file: filepath.Join(t.TempDir(), "last"), min: time.Minute, now: func() time.Time { return now }}
	if err := errors.Join(l.ApplySNMP(config.Config{}), l.Apply(config.Config{}), l.ApplySNMP(config.Config{})); err != nil {
		t.Fatal(err)
	}
	if in.applies != 1 || in.snmp != 2 {
		t.Errorf("%+v", in)
	}
	in.err = errors.New("no")
	if l.ApplySNMP(config.Config{}) == nil {
		t.Error("a failure is not said")
	}
	l.inner = failApplier{}
	if l.ApplySNMP(config.Config{}) == nil {
		t.Error("an applier that cannot do it says nothing")
	}
}

type failApplier struct{}

func (failApplier) Apply(config.Config) error { return nil }
