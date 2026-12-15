// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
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
