// SPDX-License-Identifier: AGPL-3.0-only

// The recording client in the configuration (docs/SIPREC.md): the recording service's configuration file.
package render

import (
	"net"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

// SIPRECConfigFile is the generated name of the recording service's configuration.
const SIPRECConfigFile = "osbc-siprec.json"

// The names the files of the recording service's TLS context have in its folder (deploy installs the copies under them).
const (
	SIPRECCAFile   = "siprec-ca.pem"
	SIPRECCertFile = "siprec-client.crt"
	SIPRECKeyFile  = "siprec-client.key"
)

// siprecServiceConfig is the file the service reads: the section's values, the first service address of the SBC to send from, and the fixed local addresses.
func siprecServiceConfig(c config.Config) (string, error) {
	s := c.SIPREC
	host := c.Listen.All()[0]
	ng, _ := strings.CutPrefix(c.RTPEngine.Socket, "udp:")
	uriHost := host
	if strings.Contains(host, ":") {
		uriHost = "[" + host + "]"
	}
	sc := siprec.ServiceConfig{
		Servers: s.Servers, Mode: s.ModeOrDefault(), Parallel: s.Parallel, TimeoutSeconds: s.WaitSeconds(),
		Control: config.SIPRECControl, NG: ng, Lookup: config.SIPRECLookupSocket,
		Local: net.JoinHostPort(host, "0"), FromURI: "sip:siprec@" + uriHost, Status: config.SIPRECStatusFile,
		Pair: c.HA != nil,
	}
	sc.Transport = s.Transport
	if s.Transport == "tls" {
		i := slices.IndexFunc(c.TLSContexts, func(t config.TLSContext) bool { return t.Name == s.TLSContext })
		if i >= 0 {
			t := c.TLSContexts[i]
			sc.CAFile = config.SIPRECDir + "/" + SIPRECCAFile
			if t.HasIdentity() {
				sc.CertFile, sc.KeyFile = config.SIPRECDir+"/"+SIPRECCertFile, config.SIPRECDir+"/"+SIPRECKeyFile
			}
		}
	}
	return sc.Marshal()
}
