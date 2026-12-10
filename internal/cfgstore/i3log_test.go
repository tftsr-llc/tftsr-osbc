// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func i3Cfg() config.Config {
	c := cfg(5060)
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.I3Logging = &config.I3Logging{ElementID: "sbc1.example.com", AgencyID: "county.example.org", InsecureHTTP: true,
		Servers: []config.I3LogServer{{URL: "http://198.51.100.60/i3"}, {URL: "http://198.51.100.61/i3"}}}
	return c
}

// Nothing renders i3 logging yet, and a build that does not know the key could not open a store that holds it after a downgrade.
func TestAConfigurationWithI3LoggingIsNotStored(t *testing.T) {
	s, _, _, _ := newStore(t)
	_, err := s.SetCandidate("alice", 0, i3Cfg())
	if !errors.Is(err, render.ErrNotImplemented) {
		t.Fatalf("candidate: %v, want ErrNotImplemented", err)
	}
	if _, _, ok := s.Candidate(); ok {
		t.Error("a candidate was stored")
	}
}

func TestAnImportWithI3LoggingIsNotStored(t *testing.T) {
	s, _, _, _ := newStore(t)
	_, err := s.Import("alice", 0, true, func(base config.Config) (config.Config, error) { return i3Cfg(), nil })
	if !errors.Is(err, render.ErrNotImplemented) {
		t.Fatalf("import: %v, want ErrNotImplemented", err)
	}
	if _, _, ok := s.Candidate(); ok {
		t.Error("a candidate was stored")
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
