// SPDX-License-Identifier: AGPL-3.0-only

// The MSRP relay in the configuration (docs/MSRP.md): the sidecar's configuration file. The signalling side comes with the next slice.
package render

import (
	"net"
	"strconv"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

// MSRPConfigFile is the generated name of the sidecar's configuration.
const MSRPConfigFile = "osbc-msrp.json"

// MSRPCertFile and MSRPKeyFile are the sidecar's copies of the certificate and key it presents on MSRPS.
const (
	MSRPCertFile = msrp.ServiceCertFile
	MSRPKeyFile  = msrp.ServiceKeyFile
)

// msrpSidecarConfig is the file the sidecar reads: the section's values (with their defaults) and the relay's port on every service address of the SBC.
func msrpSidecarConfig(c config.Config) (string, error) {
	m := c.MSRP
	sc := msrp.ServiceConfig{Control: m.ControlAddr(), MaxSessions: m.SessionLimit(), MaxMessageBytes: int64(m.MessageLimit()), ContentTypes: m.Types()}
	if f := m.Files; f != nil {
		sc.FileTypes, sc.MaxFileBytes = f.ContentTypes, int64(f.MaxBytes)
		sc.FileBytesPerSecond, sc.FileBytesPerSecondAll = int64(f.BytesPerSecond), int64(f.TotalBytesPerSecond)
	}
	for _, a := range c.Listen.All() {
		sc.Listen = append(sc.Listen, net.JoinHostPort(a, strconv.Itoa(m.RelayPort())))
	}
	if m.Secure() {
		relay := tlsContext(c, m.TLSContext)
		sc.TLS = &msrp.ServiceTLS{Port: m.SecurePort(), MinVersion: relay.MinVersion, Callers: msrp.ServiceAuthority{CAFile: relay.CAFile, CRL: msrpCRL(relay)}}
		for _, t := range c.Trunks {
			if t.MSRPTLSContext != "" {
				sc.TLS.Trunks = append(sc.TLS.Trunks, msrp.ServiceAuthority{Name: t.MSRPTLSContext, CAFile: tlsContext(c, t.MSRPTLSContext).CAFile, CRL: msrpCRL(tlsContext(c, t.MSRPTLSContext))})
			}
		}
	}
	return sc.Marshal()
}

// msrpQueryTimeoutMS is how long a SIP worker waits for the relay on the loopback when LoST is not in use (which has its own, longer wait): the relay answers in
// milliseconds, and one that hangs must not hold the workers that 911 voice needs.
const msrpQueryTimeoutMS = 750

// msrpCRL is the file of the context's revocation lists, when it has addresses for them: whether a list is there yet is the relay's to find out.
func msrpCRL(tc config.TLSContext) string {
	if len(tc.CRLURLs) == 0 {
		return ""
	}
	return CRLDir + "/" + tc.Name + ".pem"
}

// tlsContext is the context of that name, or one with no files.
func tlsContext(c config.Config, name string) config.TLSContext {
	for _, t := range c.TLSContexts {
		if t.Name == name {
			return t
		}
	}
	return config.TLSContext{}
}
