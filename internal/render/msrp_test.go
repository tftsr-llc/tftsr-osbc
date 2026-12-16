// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

func msrpRenderConfig() config.Config {
	c := emergencyConfig()
	c.MSRP = &config.MSRP{}
	c.Trunks[0].MSRP = true
	return c
}

func TestTheMSRPRelayNeedsTheNENAFeature(t *testing.T) {
	c := msrpRenderConfig()
	for name, e := range map[string]license.Entitlements{
		"free":   license.Free(),
		"others": licenseWith(license.FeatureHA, license.FeatureSIPREC, license.FeatureLoST),
	} {
		f, err := KamailioFor(c, e)
		if !errors.Is(err, ErrNotLicensed) || f != nil {
			t.Errorf("%s: files %d, err %v, want ErrNotLicensed and no files", name, len(f), err)
		}
	}
	// the emergency class has the same feature, so the refusal must be the relay's own: take the class out of the check by testing the message
	if _, err := KamailioFor(c, license.Free()); err == nil || (!strings.Contains(err.Error(), "MSRP relay") && !strings.Contains(err.Error(), "emergency class")) {
		t.Errorf("the refusal: %v", err)
	}
	c2 := c
	c2.Emergency = nil // not a valid configuration, but the gate is what is looked at: only the relay's own gate may refuse
	if _, err := KamailioFor(c2, license.Free()); err == nil || !strings.Contains(err.Error(), "MSRP relay") {
		t.Errorf("the relay's own gate: %v", err)
	}
	if _, err := KamailioFor(c, licenseWith(license.FeatureNENA)); err != nil {
		t.Fatalf("with the feature: %v", err)
	}
	if _, err := KamailioFor(c, license.Free()); err == nil || !strings.Contains(err.Error(), `"nena"`) {
		t.Errorf("the refusal does not name the feature: %v", err)
	}
}

func msrpFiles(t *testing.T, c config.Config) Files {
	t.Helper()
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The sidecar gets one document with the section's values and every service address of the SBC, which the sidecar parses as it is written.
func TestTheMSRPSidecarGetsItsOwnConfiguration(t *testing.T) {
	c := msrpRenderConfig()
	c.Listen.Addresses = []string{"2001:db8::10"}
	c.Trunks[1].Host = "198.51.100.30" // with both families a trunk is an address
	c.MSRP = &config.MSRP{Port: 2900, MaxSessions: 7, MaxMessageBytes: 4096, ContentTypes: []string{"text/plain"}}
	doc := msrpFiles(t, c)[MSRPConfigFile]
	sc, err := msrp.ParseServiceConfig(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("%v in %q", err, doc)
	}
	want := []string{c.Listen.Address + ":2900", "[2001:db8::10]:2900"}
	if !slices.Equal(sc.Listen, want) || sc.MaxSessions != 7 || sc.MaxMessageBytes != 4096 || !slices.Equal(sc.ContentTypes, []string{"text/plain"}) {
		t.Errorf("%+v, want listen %v", sc, want)
	}
}

func TestTheMSRPSidecarDefaultsAreWritten(t *testing.T) {
	sc, err := msrp.ParseServiceConfig(strings.NewReader(msrpFiles(t, msrpRenderConfig())[MSRPConfigFile]))
	if err != nil {
		t.Fatal(err)
	}
	if sc.Control != config.MSRPControl || sc.MaxSessions != config.DefaultMSRPSessions || sc.MaxMessageBytes != config.DefaultMSRPMessageBytes ||
		!slices.Equal(sc.ContentTypes, config.DefaultMSRPTypes) || !strings.HasSuffix(sc.Listen[0], ":2855") {
		t.Errorf("%+v", sc)
	}
}

func TestWithoutTheMSRPSectionThereIsNoSidecarConfiguration(t *testing.T) {
	if _, ok := msrpFiles(t, emergencyConfig())[MSRPConfigFile]; ok {
		t.Error("a configuration for the sidecar without the section")
	}
}
