// SPDX-License-Identifier: AGPL-3.0-only

// The recording client in the configuration (docs/SIPREC.md): the recording service's configuration file.
package render

import (
	"net"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

// SIPRECConfigFile is the generated name of the recording service's configuration.
const SIPRECConfigFile = "osbc-siprec.json"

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
	}
	return sc.Marshal()
}
