// SPDX-License-Identifier: AGPL-3.0-only

// LoST routing in the configuration (docs/LOST.md).
//
// A call that is routed by location waits for the sidecar, so it is processed by workers of its own: event_route[core:pre-routing], which every process
// that receives SIP runs, hands the INVITE to them, never more at once than there are of them, and a further one is processed where it arrived and goes
// to the default trunk. In its worker the call asks the sidecar first and then runs request_route as every other call does.
package render

import (
	"encoding/json"
	"path/filepath"
	"slices"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const (
	// lostQueryURL is the sidecar (cmd/osbc-lost); its port is held by osbc-lost.socket and open to the user kamailio only.
	lostQueryURL = "http://127.0.0.1:8095/v1/route"
	// lostQueryTimeoutMS is how long a worker waits for the sidecar, which answers within 1.5 s.
	lostQueryTimeoutMS = 2000
	// lostPlaceSeconds is how long a worker's place is held at most: a script that ends without giving it back frees it then.
	lostPlaceSeconds = 10
	// LoSTConfigFile is the generated name of the sidecar's configuration.
	LoSTConfigFile = "osbc-lost.json"
	// The names the files of the sidecar's TLS context have in its folder (deploy installs the copies under them).
	LoSTCAFile, LoSTCertificateFile, LoSTPrivateKeyFile = "lost-ca.pem", "lost-client.crt", "lost-client.key"
)

// lostTargets are the trunks a call routed by location can take: those with lost_uris and the default one, by name.
func lostTargets(c config.Config) []string {
	if c.LoST == nil {
		return nil
	}
	var out []string
	for _, t := range c.Trunks {
		if len(t.LoSTURIs) > 0 || t.Name == c.LoST.DefaultTrunk {
			out = append(out, t.Name)
		}
	}
	slices.Sort(out)
	return out
}

// lostSidecarConfig is the configuration the sidecar reads: the one the SBC runs, with the files of the TLS context of the LoST servers named as the
// sidecar's own copies are (it has no right to the folder that holds every key of the SBC). It holds no secret.
func lostSidecarConfig(c config.Config) (string, error) {
	c.TLSContexts = slices.Clone(c.TLSContexts)
	for i, t := range c.TLSContexts {
		if t.Name != c.LoST.TLSContext {
			continue
		}
		as := func(p, name string) string {
			if p == "" {
				return ""
			}
			return filepath.Join(filepath.Dir(p), name)
		}
		t.CAFile, t.CertificateFile, t.PrivateKeyFile = as(t.CAFile, LoSTCAFile), as(t.CertificateFile, LoSTCertificateFile), as(t.PrivateKeyFile, LoSTPrivateKeyFile)
		c.TLSContexts[i] = t
	}
	b, err := json.MarshalIndent(c, "", "  ")
	return string(b) + "\n", err
}
