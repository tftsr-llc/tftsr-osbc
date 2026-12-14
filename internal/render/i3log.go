// SPDX-License-Identifier: AGPL-3.0-only

// NENA i3 logging in the configuration (docs/I3-LOGGING.md).
package render

import (
	"encoding/json"
	"path/filepath"
	"slices"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// I3ConfigFile is the generated name of the logging service's configuration.
const I3ConfigFile = "osbc-i3log.json"

// The names the files of the logging service have in its folder (deploy installs the copies under them).
const I3CAFile, I3CertificateFile, I3PrivateKeyFile, I3SigningKeyFile, I3SigningCertFile = "i3-ca.pem", "i3-client.crt", "i3-client.key", "i3-signing.key", "i3-signing.crt"

// i3ServiceConfig is the configuration the logging service reads: the one the SBC runs, with the files of its TLS context and signing key named as the
// service's own copies are (it has no right to the folder that holds every key of the SBC). It holds no secret.
func i3ServiceConfig(c config.Config) (string, error) {
	c.TLSContexts = slices.Clone(c.TLSContexts)
	l := *c.I3Logging
	c.I3Logging = &l
	as := func(p, name string) string {
		if p == "" {
			return ""
		}
		return filepath.Join(filepath.Dir(p), name)
	}
	for i, t := range c.TLSContexts {
		if t.Name == l.TLSContext {
			t.CAFile, t.CertificateFile, t.PrivateKeyFile = as(t.CAFile, I3CAFile), as(t.CertificateFile, I3CertificateFile), as(t.PrivateKeyFile, I3PrivateKeyFile)
			c.TLSContexts[i] = t
		}
	}
	l.Signing.Key, l.Signing.Cert = as(l.Signing.Key, I3SigningKeyFile), as(l.Signing.Cert, I3SigningCertFile)
	b, err := json.MarshalIndent(c, "", "  ")
	return string(b) + "\n", err
}
