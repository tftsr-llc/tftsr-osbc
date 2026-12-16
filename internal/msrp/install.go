// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
)

// Install turns the sidecar's rendered configuration into the one it reads: each authority's file is replaced by the certificates in it. Only certificate
// blocks are taken over, so that nothing else a file holds (a key put there by mistake) reaches a file the sidecar's group reads. read gets the paths the
// renderer wrote. A document with no secure side is returned as it is.
func Install(doc string, read func(path string) ([]byte, error)) (string, error) {
	var c ServiceConfig
	if err := json.Unmarshal([]byte(doc), &c); err != nil {
		return "", fmt.Errorf("msrp: the rendered configuration: %w", err)
	}
	if c.TLS == nil {
		return doc, nil
	}
	if err := c.ValidateTemplate(); err != nil {
		return "", fmt.Errorf("msrp: the rendered configuration: %w", err)
	}
	t := *c.TLS
	t.Trunks = append([]ServiceAuthority(nil), t.Trunks...)
	fill := func(a *ServiceAuthority) error {
		b, err := read(a.CAFile)
		if err != nil {
			return fmt.Errorf("msrp: the authority %s: %w", a.CAFile, err)
		}
		if a.PEM = certificates(b); a.PEM == "" {
			return fmt.Errorf("msrp: the authority %s holds no certificate", a.CAFile)
		}
		a.CAFile = ""
		return nil
	}
	if err := fill(&t.Callers); err != nil {
		return "", err
	}
	for i := range t.Trunks {
		if err := fill(&t.Trunks[i]); err != nil {
			return "", err
		}
	}
	c.TLS = &t
	if err := c.Validate(); err != nil {
		return "", fmt.Errorf("msrp: the installed configuration: %w", err)
	}
	out, err := c.Marshal()
	if err == nil && len(out) > maxServiceConfigBytes {
		return "", fmt.Errorf("msrp: the authorities are too large: the sidecar's configuration would be %d bytes, it reads at most %d", len(out), maxServiceConfigBytes)
	}
	return out, err
}

// certificates are the certificate blocks of b that parse, encoded again.
func certificates(b []byte) string {
	var out strings.Builder
	for {
		var p *pem.Block
		p, b = pem.Decode(b)
		if p == nil {
			return out.String()
		}
		if p.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(p.Bytes); err == nil {
			out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Bytes}))
		}
	}
}
