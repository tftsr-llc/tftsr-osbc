// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"errors"
	"strings"
	"testing"
)

// The apply puts the authorities themselves into the sidecar's file, which the sidecar then reads.
func TestInstallingPutsTheAuthoritiesInTheFile(t *testing.T) {
	a, b := newPKI(t, "callers"), newPKI(t, "psap")
	files := map[string]string{"/etc/osbc/tls/callers.pem": a.authority(), "/etc/osbc/tls/psap.pem": b.authority()}
	tmpl, err := ServiceConfig{Control: "127.0.0.1:8097", Listen: []string{"192.0.2.10:2855"}, TLS: &ServiceTLS{Port: 2856,
		Callers: ServiceAuthority{CAFile: "/etc/osbc/tls/callers.pem"}, Trunks: []ServiceAuthority{{Name: "psap", CAFile: "/etc/osbc/tls/psap.pem"}}}}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	read := func(p string) ([]byte, error) {
		if s, ok := files[p]; ok {
			return []byte(s), nil
		}
		return nil, errors.New("no such file")
	}
	doc, err := Install(tmpl, read)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseServiceConfig(strings.NewReader(doc))
	if err != nil || c.TLS.Callers.PEM != a.authority() || c.TLS.Trunks[0].PEM != b.authority() || strings.Contains(doc, "ca_file") {
		t.Fatalf("%v in %q", err, doc)
	}
	// a key put in the place of a certificate never reaches the file
	files["/etc/osbc/tls/psap.pem"] = b.authority() + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	doc, err = Install(tmpl, read)
	if err != nil || strings.Contains(doc, "PRIVATE KEY") {
		t.Fatalf("%v %q", err, doc)
	}
	delete(files, "/etc/osbc/tls/psap.pem")
	if _, err := Install(tmpl, read); err == nil {
		t.Fatal("installed with an authority that cannot be read")
	}
	files["/etc/osbc/tls/psap.pem"] = "not a certificate"
	if _, err := Install(tmpl, read); err == nil {
		t.Fatal("installed with a file that holds no certificate")
	}
	plain := `{"control":"127.0.0.1:8097","listen":["192.0.2.10:2855"]}`
	if got, err := Install(plain, read); err != nil || got != plain {
		t.Fatalf("a configuration with no secure side is left as it is: %q %v", got, err)
	}
}
