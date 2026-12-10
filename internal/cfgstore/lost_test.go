// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func lostCfg() config.Config {
	c := cfg(5060)
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.LoST = &config.LoST{Servers: []string{"http://198.51.100.50:3100/lost"}, InsecureHTTP: true, DefaultTrunk: "carrier-a"}
	c.Trunks[0].LoSTURIs = []string{"sip:psap@esrp.example.com"}
	return c
}

// Now that LoST routing is rendered, a configuration with it is stored.
func TestAConfigurationWithLoSTIsStored(t *testing.T) {
	s, _, _, _ := newStore(t)
	if _, err := s.SetCandidate("alice", 0, lostCfg()); err != nil {
		t.Fatal(err)
	}
	if c, _, ok := s.Candidate(); !ok || c.LoST == nil {
		t.Error("the candidate lacks the lost section")
	}
	// the trunk fields without the section are not valid at all
	orphan := lostCfg()
	orphan.LoST = nil
	if _, err := s.SetCandidate("alice", s.CandidateRevision(), orphan); !errors.Is(err, ErrInvalid) {
		t.Errorf("trunk LoST fields alone: %v, want ErrInvalid", err)
	}
}

// lostApplier is newApplier licensed for LoST routing, recording what ran in which order.
func lostApplier(t *testing.T) (*SystemApplier, *[]string, *error, string) {
	t.Helper()
	root := t.TempDir()
	ran, fail := &[]string{}, new(error)
	a := &SystemApplier{Root: root,
		Entitlements: func() license.Entitlements {
			e := license.Free()
			e.Features = append(e.Features, license.FeatureNENA, license.FeatureLoST)
			return e
		},
		Check:   func(context.Context) error { return nil },
		Restart: func(context.Context) error { *ran = append(*ran, "kamailio"); return nil },
		// the sidecar's set-up reads what was installed for it
		LoSTSetup: func(context.Context) error {
			_, err := os.Stat(filepath.Join(root, "etc/osbc-lost/osbc.json"))
			*ran = append(*ran, "lost:"+strconv.FormatBool(err == nil))
			e := *fail
			*fail = nil
			return e
		},
	}
	return a, ran, fail, root
}

func wantRan(t *testing.T, ran *[]string, want ...string) {
	t.Helper()
	if !slices.Equal(*ran, want) {
		t.Errorf("ran %v, want %v", *ran, want)
	}
	*ran = nil
}

// The sidecar is set up before the signalling service that calls it is restarted: its port is then held. It is taken down after the restart.
func TestTheSidecarIsSetUpBeforeKamailioAndStoppedAfterIt(t *testing.T) {
	a, ran, _, root := lostApplier(t)
	if err := a.Apply(lostCfg()); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "lost:true", "kamailio")

	// a change of the sidecar's configuration alone drops no call
	c := lostCfg()
	c.LoST.TimeoutMS = 500
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "lost:true")

	// a change of nothing the sidecar reads does not restart it, so a LoST server's name that does not resolve cannot block it
	c.Trunks[0].Host = "203.0.113.77"
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "kamailio")

	without := lostCfg()
	without.LoST, without.Trunks[0].LoSTURIs = nil, nil
	if err := a.Apply(without); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "kamailio", "lost:false")
	if _, err := os.Stat(filepath.Join(root, "etc/osbc-lost/osbc.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the sidecar's configuration is left: %v", err)
	}
}

func TestTheSidecarGetsCopiesOfTheFilesOfItsTLSContext(t *testing.T) {
	a, _, _, root := lostApplier(t)
	c := lostCfg()
	c.TLSContexts = []config.TLSContext{{Name: "ecrf", CAFile: "/etc/osbc/tls/county.pem", CertificateFile: "/etc/osbc/tls/me.crt", PrivateKeyFile: "/etc/osbc/tls/me.key"}}
	c.LoST.Servers, c.LoST.InsecureHTTP, c.LoST.TLSContext = []string{"https://ecrf.example.com/lost"}, false, "ecrf"
	if err := a.Apply(c); err == nil {
		t.Error("applied without the files of the TLS context")
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/osbc/tls"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"county.pem", "me.crt", "me.key"} {
		if err := os.WriteFile(filepath.Join(root, "etc/osbc/tls", n), []byte("the "+n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{render.LoSTCAFile: "county.pem", render.LoSTCertificateFile: "me.crt", render.LoSTPrivateKeyFile: "me.key"} {
		p := filepath.Join(root, "etc/osbc-lost", name)
		b, err := os.ReadFile(p) //nolint:gosec // a test
		if err != nil || string(b) != "the "+src {
			t.Errorf("%s: %q %v", name, b, err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
}

// A sidecar that cannot be set up fails the apply: its port would not be held. The previous files come back and are set up again.
func TestAFailedSidecarSetUpPutsThePreviousConfigurationBack(t *testing.T) {
	a, ran, fail, root := lostApplier(t)
	*fail = errors.New("the port is taken")
	if err := a.Apply(lostCfg()); err == nil {
		t.Fatal("applied")
	}
	wantRan(t, ran, "lost:true", "lost:false")
	if _, err := os.Stat(filepath.Join(root, "etc/kamailio/kamailio.cfg")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("kamailio.cfg is left: %v", err)
	}
}

// A licence that lapses keeps what runs: nothing is rendered, so nothing is touched.
func TestALapsedLoSTLicenceKeepsTheRunningConfiguration(t *testing.T) {
	a, ran, _, root := lostApplier(t)
	if err := a.Apply(lostCfg()); err != nil {
		t.Fatal(err)
	}
	*ran = nil
	a.Entitlements = license.Free
	if err := a.Apply(lostCfg()); !errors.Is(err, render.ErrNotLicensed) {
		t.Errorf("%v", err)
	}
	wantRan(t, ran)
	if _, err := os.Stat(filepath.Join(root, "etc/osbc-lost/osbc.json")); err != nil {
		t.Error(err)
	}
}

// A change of the firewall's rules together with the sidecar's files sets the sidecar up once.
func TestTheSidecarIsSetUpOnceWhenTheFirewallRulesChangeToo(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	sets := 0
	a.Entitlements = func() license.Entitlements {
		e := license.Free()
		e.Features = append(e.Features, license.FeatureNENA, license.FeatureLoST)
		return e
	}
	a.LoSTSetup = func(context.Context) error { sets++; return nil }
	with := func(port int) config.Config {
		c, l := netCfg(port), lostCfg()
		c.Emergency, c.LoST, c.Trunks[0].LoSTURIs = l.Emergency, l.LoST, l.Trunks[0].LoSTURIs
		c.LoST.DefaultTrunk = c.Trunks[0].Name
		return c
	}
	if err := a.Apply(with(5060)); err != nil {
		t.Fatal(err)
	}
	for i, port := range []int{5060, 5061} { // the rules and the sidecar alone, then with the signalling too
		sets, f.log = 0, nil
		c := with(port)
		c.LoST.TimeoutMS = 500 + i
		c.Interfaces[0].AllowedSources = []string{"10.0.0.0/24", fmt.Sprintf("10.9.%d.0/24", i)}
		if err := a.Apply(c); err != nil {
			t.Fatal(err)
		}
		if sets != 1 || !strings.Contains(strings.Join(f.log, ","), "nft-load") {
			t.Errorf("%d: %d set-ups, %v", i, sets, f.log)
		}
	}
}
