// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// The license bounds the calls held at once. The bound the publisher pushes into the running service takes over from the one of the configuration. Under a paid
// license a 911 call is never refused for it (owner decision, 2026-12-24): it goes over the number and is counted. The free tier and a trial stay hard.
func TestNoMoreCallsAreHeldThanTheLicenseHasButAPaid911Call(t *testing.T) {
	paid, trial := nenaLicense(), nenaLicense()
	paid.Edition, trial.Edition = license.EditionBusiness, license.EditionEvaluation // nenaLicense names the free edition
	for name, tc := range map[string]struct {
		ent          license.Entitlements
		want, absent []string // of the probe
		stats        map[string]string
	}{
		// a weak marker is not "a 911 call": it is refused at a paid license's number too
		"a paid license": {paid, []string{"weak=503", "emergency=503", "number=up"}, nil, // ("emergency": the marker on a call to an ordinary number)
			map[string]string{"license_refused": "value: 3", "license_refused_emergency": "value: 2", "license_exceeded_emergency": "value: 1"}},
		"a trial": {trial, []string{"emergency=503", "number=503"}, []string{"license_exceeded_emergency"},
			map[string]string{"license_refused": "value: 3", "license_refused_emergency": "value: 3"}},
		"the free tier": {license.Free(), []string{"emergency=503", "number=503"}, []string{"license_exceeded_emergency"},
			map[string]string{"license_refused": "value: 6"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSBC(t)
			e := tc.ent
			s.ent, s.capped = &e, true
			s.boot(func(c *config.Config) {
				if e.Has(license.FeatureNENA) {
					c.Emergency = &config.Emergency{Numbers: []string{"911"}}
				}
			}, nil, nil)
			mustContain(t, s.probe("license-cap"), append([]string{"sixth=503", "bye=OK", "after-bye=up", "pushed-6=up,503", "pushed-none=up", "regular=503"}, tc.want...)...)
			for stat, want := range tc.stats {
				if got := s.kamcmd("htable.get", "stats", stat); !strings.Contains(got, want) {
					t.Errorf("%s = %q, want %q", stat, got, want)
				}
			}
			for _, stat := range tc.absent {
				if got := s.kamcmd("htable.get", "stats", stat); strings.Contains(got, "value:") {
					t.Errorf("%s = %q", stat, got)
				}
			}
		})
	}
}

// Calls that arrive together do not pass a small number: counting them and taking one more is one step.
func TestABurstOfCallsDoesNotPassTheFreeTiersNumber(t *testing.T) {
	s := newSBC(t)
	e := license.Free()
	s.ent, s.capped = &e, true
	s.boot(nil, nil, nil)
	mustContain(t, s.probe("license-burst"), "admitted=5")
}

// The shipped program says the published number to a running signalling service, over its real control socket.
func TestTheLicenseProgramPushesThePublishedNumberToARunningSBC(t *testing.T) {
	s := startSBC(t, nil)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"),
		"go", "build", "-o", filepath.Join(s.dir, "osbc-license"), "./cmd/osbc-license"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	status := filepath.Join(s.dir, "status.json")
	if err := license.Publish(status, license.Status{State: license.StateActive, Entitlements: license.Entitlements{Edition: license.EditionEnterprise, MaxSessions: 6000},
		Expires: time.Now().Add(time.Hour)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	// a copy in the container, so that it belongs to its root
	if out, err := s.exec("sh", "-c", "cp /work/status.json /root/status.json && chmod 0644 /root/status.json && /work/osbc-license push -out /root/status.json"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := s.kamcmd("htable.get", "lic", "cap"); !strings.Contains(got, "value: 6000") {
		t.Errorf("the signalling service has %q", got)
	}
}
