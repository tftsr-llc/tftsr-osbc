// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func siprecCfg() config.Config {
	c := cfg(5060)
	c.SIPREC = &config.SIPREC{Servers: []string{"192.0.2.20:5060"}}
	return c
}

func siprecApplier(t *testing.T) (*SystemApplier, *[]string, string) {
	t.Helper()
	root := t.TempDir()
	ran := &[]string{}
	a := &SystemApplier{Root: root,
		Entitlements: func() license.Entitlements {
			e := license.Free()
			e.Features = append(e.Features, license.FeatureSIPREC)
			return e
		},
		Check:   func(context.Context) error { return nil },
		Restart: func(context.Context) error { *ran = append(*ran, "kamailio"); return nil },
		SIPRECSetup: func(context.Context) error {
			_, err := os.Stat(filepath.Join(root, "etc/osbc-siprec/osbc.json"))
			*ran = append(*ran, "siprec:"+strconv.FormatBool(err == nil))
			return nil
		},
	}
	return a, ran, root
}

func TestAConfigurationWithTheRecordingClientIsStored(t *testing.T) {
	s, _, _, _ := newStore(t)
	if _, err := s.SetCandidate("alice", 0, siprecCfg()); err != nil {
		t.Fatal(err)
	}
	bad := siprecCfg()
	bad.SIPREC.Servers = nil
	if _, err := s.SetCandidate("alice", s.CandidateRevision(), bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("a section with no server: %v, want ErrInvalid", err)
	}
}

// The recording service is set up on its own: nothing in the signalling service's script depends on it, so no call is dropped by a change of it.
func TestTheRecordingServiceIsSetUpAloneAndStoppedWhenTheSectionGoes(t *testing.T) {
	a, ran, root := siprecApplier(t)
	// the first install writes the signalling service's files too; the service is set up before its restart
	if err := a.Apply(siprecCfg()); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "siprec:true", "kamailio")

	c := siprecCfg()
	c.SIPREC.TimeoutSeconds = 4
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "siprec:true")

	without := siprecCfg()
	without.SIPREC = nil
	if err := a.Apply(without); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "siprec:false")
	if _, err := os.Stat(filepath.Join(root, "etc/osbc-siprec/osbc.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the service's configuration is left: %v", err)
	}
}

func TestARecordingServiceThatCannotBeSetUpPutsTheOldConfigurationBack(t *testing.T) {
	a, _, root := siprecApplier(t)
	if err := a.Apply(siprecCfg()); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(filepath.Join(root, "etc/osbc-siprec/osbc.json")) //nolint:gosec // a temporary directory of the test
	a.SIPRECSetup = func(context.Context) error { return errors.New("will not start") }
	c := siprecCfg()
	c.SIPREC.Servers = []string{"192.0.2.99:5060"}
	if err := a.Apply(c); err == nil {
		t.Fatal("a service that did not start was taken as set up")
	}
	got, _ := os.ReadFile(filepath.Join(root, "etc/osbc-siprec/osbc.json")) //nolint:gosec // a temporary directory of the test
	if string(got) != string(first) {
		t.Fatalf("the previous configuration is not back:\n%s", got)
	}
}
