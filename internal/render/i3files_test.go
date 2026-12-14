// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func i3FilesOf(t *testing.T, c config.Config) Files {
	t.Helper()
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The logging service gets the configuration the SBC runs, with its TLS and signing files named as its own copies are.
func TestTheI3ServiceGetsItsOwnConfiguration(t *testing.T) {
	c := i3RenderConfig()
	c.I3Logging.Signing = config.I3Signing{Key: "/etc/osbc/tls/sig-a.key", Cert: "/etc/osbc/tls/sig-a.pem"}
	doc := i3FilesOf(t, c)[I3ConfigFile]
	got, err := config.Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("%v in %q", err, doc)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	tc := got.TLSContexts[0]
	if tc.CAFile != "/etc/osbc/tls/"+I3CAFile || tc.CertificateFile != "/etc/osbc/tls/"+I3CertificateFile || tc.PrivateKeyFile != "/etc/osbc/tls/"+I3PrivateKeyFile {
		t.Errorf("TLS files %q %q %q", tc.CAFile, tc.CertificateFile, tc.PrivateKeyFile)
	}
	if s := got.I3Logging.Signing; s.Key != "/etc/osbc/tls/"+I3SigningKeyFile || s.Cert != "/etc/osbc/tls/"+I3SigningCertFile {
		t.Errorf("signing files %q %q", s.Key, s.Cert)
	}
	// the configuration that was rendered is not changed
	if c.TLSContexts[0].CAFile != "/etc/osbc/tls/logs-ca.pem" || c.I3Logging.Signing.Key != "/etc/osbc/tls/sig-a.key" {
		t.Error("the caller's configuration was changed")
	}
}

func TestTheI3ServiceConfigurationWithoutSigningNamesNone(t *testing.T) {
	got, err := config.Parse(strings.NewReader(i3FilesOf(t, i3RenderConfig())[I3ConfigFile]))
	if err != nil {
		t.Fatal(err)
	}
	if got.I3Logging.Signing.Key != "" || got.I3Logging.Signing.Cert != "" {
		t.Errorf("signing %+v", got.I3Logging.Signing)
	}
}

func TestWithoutI3LoggingThereIsNoServiceConfiguration(t *testing.T) {
	if _, ok := i3FilesOf(t, emergencyConfig())[I3ConfigFile]; ok {
		t.Error("a configuration for the logging service without the section")
	}
}
