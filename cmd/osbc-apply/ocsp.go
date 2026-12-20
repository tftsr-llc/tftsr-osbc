// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
)

const maxCertFile = 1 << 20

// firstCertificate is the first certificate of a PEM file (the leaf of a chain): the pinned certificate.
func firstCertificate(b []byte) (string, bool) {
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return "", false
		}
		if blk.Type == "CERTIFICATE" {
			return string(pem.EncodeToMemory(blk)), true
		}
	}
}

// ocspSources reads, as root, the public certificates the OCSP fetcher needs (it cannot read /etc/osbc/tls): each context's authorities and the first
// certificate of each pinned file. A file that is not a certificate leaves its context out, and the log says which.
func ocspSources(root string, c config.Config, log io.Writer) []ocsp.Source {
	var out []ocsp.Source
	for _, tc := range c.TLSContexts {
		if tc.OCSPURL == "" {
			continue
		}
		ca, err := os.ReadFile(filepath.Join(root, tc.CAFile)) //nolint:gosec // a CA file the configuration names, under /etc/osbc/tls
		cas, cerr := crl.CertificatesOnly(ca)
		// a file that cannot be read keeps the context in the sources, empty: the entries it holds are not cleared, and the alarm says at once that the
		// peer is not checked (a context left out would end the refusals of a revoked peer without a word)
		s := ocsp.Source{Context: tc.Name, URL: tc.OCSPURL}
		if err != nil || len(ca) > maxCertFile || cerr != nil {
			_, _ = fmt.Fprintln(log, "osbc-apply: the authorities of", tc.Name, "cannot be read for OCSP")
		} else {
			s.CAs = string(cas)
		}
		for _, f := range tc.OCSPCertFiles {
			b, err := os.ReadFile(filepath.Join(root, f)) //nolint:gosec // a certificate file the configuration names, under /etc/osbc/tls
			pemText, found := firstCertificate(b)
			if err != nil || len(b) > maxCertFile || !found {
				_, _ = fmt.Fprintln(log, "osbc-apply: the pinned certificate", path.Base(f), "of", tc.Name, "is not a certificate file: it is not checked by OCSP")
				pemText = ""
			}
			s.Certs = append(s.Certs, ocsp.Cert{Name: path.Base(f), PEM: pemText})
		}
		out = append(out, s)
	}
	return out
}

// writeOCSPSources leaves the sources where the fetcher and the installer read them (the installer also reads them from there: they hold public certificates and
// addresses only, and the directory is root's). Sources that are none are written too, so that the entries of a context that stopped pinning are cleared.
func writeOCSPSources(root string, c config.Config, log io.Writer) {
	srcs := ocspSources(root, c, log)
	d := filepath.Join(root, ocsp.SourcesDir)
	if _, err := os.Stat(d); len(srcs) == 0 && err != nil {
		return // nothing pins a certificate here and never did
	}
	if err := ocsp.WriteSources(d, srcs); err != nil {
		_, _ = fmt.Fprintln(log, "osbc-apply: the OCSP sources were not written:", err)
	}
}
