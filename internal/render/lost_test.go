// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func lostRenderConfig() config.Config {
	c := emergencyConfig()
	c.LoST = &config.LoST{Servers: []string{"http://198.51.100.50:3100/lost"}, InsecureHTTP: true, DefaultTrunk: "psap"}
	c.Trunks[1].LoSTURIs = []string{"sip:psap@esrp.example.com"}
	return c
}

func licenseWith(f ...license.Feature) license.Entitlements {
	e := license.Free()
	e.Features = append(e.Features, f...)
	return e
}

func TestLoSTNeedsTheNENAAndLoSTFeatures(t *testing.T) {
	c := lostRenderConfig()
	for name, e := range map[string]license.Entitlements{
		"free":      license.Free(),
		"nena only": licenseWith(license.FeatureNENA),
		"lost only": licenseWith(license.FeatureLoST),
		"others":    licenseWith(license.FeatureHA, license.FeatureSIPREC),
	} {
		f, err := KamailioFor(c, e)
		if !errors.Is(err, ErrNotLicensed) || f != nil {
			t.Errorf("%s: files %d, err %v, want ErrNotLicensed and no files", name, len(f), err)
		}
	}
	_, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err == nil || !strings.Contains(err.Error(), `"lost"`) {
		t.Errorf("the refusal does not name the lost feature: %v", err)
	}
}

// Until the routing exists, a licensed host must not take the section and then route as if it were not there.
func TestLoSTIsRefusedAsNotImplemented(t *testing.T) {
	f, err := KamailioFor(lostRenderConfig(), licenseWith(license.FeatureNENA, license.FeatureLoST))
	if !errors.Is(err, ErrNotImplemented) || errors.Is(err, ErrNotLicensed) || f != nil {
		t.Fatalf("files %d, err %v, want ErrNotImplemented and no files", len(f), err)
	}
	for _, s := range []string{"not implemented yet", "LoST", "lost"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("%q does not say %q", err, s)
		}
	}
}

// An invalid section is reported as invalid whatever the license.
func TestAnInvalidLoSTSectionIsInvalidFirst(t *testing.T) {
	c := lostRenderConfig()
	c.LoST.DefaultTrunk = "nowhere"
	if _, err := Kamailio(c); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

// The license of the feature alone changes nothing in what a configuration without the section renders.
func TestWithoutALoSTSectionTheRenderIsUnchanged(t *testing.T) {
	c := emergencyConfig()
	plain, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	both, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != len(both) {
		t.Fatalf("%d files, then %d", len(plain), len(both))
	}
	for name, content := range plain {
		if both[name] != content {
			t.Errorf("%s differs", name)
		}
	}
}
