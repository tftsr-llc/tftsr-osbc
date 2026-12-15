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

func msrpCfg() config.Config {
	c := cfg(5060)
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.MSRP = &config.MSRP{}
	c.Trunks[0].MSRP = true
	return c
}

// msrpApplier is an applier licensed for the relay, recording what ran in which order; the sidecar's set-up reads what was installed for it.
func msrpApplier(t *testing.T) (*SystemApplier, *[]string, string) {
	t.Helper()
	root := t.TempDir()
	ran := &[]string{}
	a := &SystemApplier{Root: root,
		Entitlements: func() license.Entitlements {
			e := license.Free()
			e.Features = append(e.Features, license.FeatureNENA)
			return e
		},
		Check:   func(context.Context) error { return nil },
		Restart: func(context.Context) error { *ran = append(*ran, "kamailio"); return nil },
		MSRPSetup: func(context.Context) error {
			_, err := os.Stat(filepath.Join(root, "etc/osbc-msrp/osbc.json"))
			*ran = append(*ran, "msrp:"+strconv.FormatBool(err == nil))
			return nil
		},
	}
	return a, ran, root
}

func TestAConfigurationWithTheMSRPRelayIsStored(t *testing.T) {
	s, _, _, _ := newStore(t)
	if _, err := s.SetCandidate("alice", 0, msrpCfg()); err != nil {
		t.Fatal(err)
	}
	orphan := msrpCfg()
	orphan.MSRP = nil
	if _, err := s.SetCandidate("alice", s.CandidateRevision(), orphan); !errors.Is(err, ErrInvalid) {
		t.Errorf("a trunk with msrp and no section: %v, want ErrInvalid", err)
	}
}

// The sidecar is set up before the signalling service is restarted and taken down after it; a change of its own configuration alone drops no call.
func TestTheMSRPSidecarIsSetUpBeforeKamailioAndStoppedAfterIt(t *testing.T) {
	a, ran, root := msrpApplier(t)
	if err := a.Apply(msrpCfg()); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "msrp:true", "kamailio")

	c := msrpCfg()
	c.MSRP.MaxSessions = 100
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "msrp:true")

	// a change of nothing the sidecar reads does not restart it
	c.Trunks[0].Host = "203.0.113.77"
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "kamailio")

	without := msrpCfg()
	without.MSRP, without.Trunks[0].MSRP = nil, false
	if err := a.Apply(without); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "kamailio", "msrp:false")
	if _, err := os.Stat(filepath.Join(root, "etc/osbc-msrp/osbc.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the sidecar's configuration is left: %v", err)
	}
}

// A sidecar that cannot be set up puts the previous files back and fails the apply.
func TestAMSRPSidecarThatFailsToSetUpFailsTheApply(t *testing.T) {
	a, ran, root := msrpApplier(t)
	a.MSRPSetup = func(context.Context) error { *ran = append(*ran, "msrp"); return errors.New("no") }
	if err := a.Apply(msrpCfg()); err == nil {
		t.Fatal("applied")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/osbc-msrp/osbc.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file stayed: %v", err)
	}
}
