// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func i3RenderConfig() config.Config {
	c := emergencyConfig()
	c.TLSContexts = []config.TLSContext{{Name: "logs", CAFile: "/etc/osbc/tls/logs-ca.pem", CertificateFile: "/etc/osbc/tls/logs.crt", PrivateKeyFile: "/etc/osbc/tls/logs.key"}}
	c.I3Logging = &config.I3Logging{ElementID: "sbc1.example.com", AgencyID: "county.example.org", TLSContext: "logs",
		Servers: []config.I3LogServer{{URL: "https://log1.example.com/i3"}, {URL: "https://log2.example.com/i3"}}}
	return c
}

func TestI3LoggingNeedsTheNENAAndLoSTFeatures(t *testing.T) {
	c := i3RenderConfig()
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

// Until the logging exists, a licensed host must not take the section and then log nothing.
func TestI3LoggingIsRefusedAsNotImplemented(t *testing.T) {
	f, err := KamailioFor(i3RenderConfig(), licenseWith(license.FeatureNENA, license.FeatureLoST))
	if !errors.Is(err, ErrNotImplemented) || errors.Is(err, ErrNotLicensed) || f != nil {
		t.Fatalf("files %d, err %v, want ErrNotImplemented and no files", len(f), err)
	}
	for _, s := range []string{"not implemented yet", "i3 logging", "i3_logging"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("%q does not say %q", err, s)
		}
	}
}

func TestAnInvalidI3LoggingSectionIsInvalidFirst(t *testing.T) {
	c := i3RenderConfig()
	c.I3Logging.ElementID = ""
	if _, err := Kamailio(c); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

// Without the section the render is the same whatever the license holds.
func TestWithoutAnI3LoggingSectionTheRenderIsUnchanged(t *testing.T) {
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
