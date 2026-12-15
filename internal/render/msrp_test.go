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
	if _, err := KamailioFor(c, licenseWith(license.FeatureNENA)); err != nil {
		t.Fatalf("with the feature: %v", err)
	}
	if _, err := KamailioFor(c, license.Free()); err == nil || !strings.Contains(err.Error(), `"nena"`) {
		t.Errorf("the refusal does not name the feature: %v", err)
	}
}
