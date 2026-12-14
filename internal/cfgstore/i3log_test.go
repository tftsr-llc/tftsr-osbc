// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func i3Cfg() config.Config {
	c := cfg(5060)
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.I3Logging = &config.I3Logging{ElementID: "sbc1.example.com", AgencyID: "county.example.org", InsecureHTTP: true,
		Servers: []config.I3LogServer{{URL: "http://198.51.100.60/i3"}, {URL: "http://198.51.100.61/i3"}}}
	return c
}

// i3 logging is stored like any section: as a candidate and by import.
func TestAConfigurationWithI3LoggingIsStored(t *testing.T) {
	s, _, _, _ := newStore(t)
	if _, err := s.SetCandidate("alice", 0, i3Cfg()); err != nil {
		t.Fatalf("candidate: %v", err)
	}
	if c, _, ok := s.Candidate(); !ok || c.I3Logging == nil || c.I3Logging.ElementID != "sbc1.example.com" {
		t.Error("the candidate lacks the i3_logging section")
	}
}

func TestAnImportWithI3LoggingIsStored(t *testing.T) {
	s, _, _, _ := newStore(t)
	if _, err := s.Import("alice", 0, true, func(base config.Config) (config.Config, error) { return i3Cfg(), nil }); err != nil {
		t.Fatalf("import: %v", err)
	}
	if c, _, ok := s.Candidate(); !ok || c.I3Logging == nil {
		t.Error("the candidate lacks the i3_logging section")
	}
}

func TestAnInvalidI3LoggingSectionIsInvalid(t *testing.T) {
	s, _, _, _ := newStore(t)
	c := i3Cfg()
	c.I3Logging.ElementID = ""
	if _, err := s.SetCandidate("alice", 0, c); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid", err)
	}
}
