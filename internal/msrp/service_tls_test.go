// SPDX-License-Identifier: AGPL-3.0-only

package msrp

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (p *pki) authority() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.cert.Raw}))
}

// writeIdentity puts a certificate of p for the addresses, with its key, where the sidecar looks for its own.
func writeIdentity(t *testing.T, dir string, p *pki, ips ...string) {
	t.Helper()
	c := p.good(ips...)
	key, err := x509.MarshalECPrivateKey(c.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		ServiceCertFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}),
		ServiceKeyFile:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key}),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func secureService(t *testing.T) (ServiceConfig, *pki, *pki) {
	t.Helper()
	callers, psap := newPKI(t, "callers"), newPKI(t, "psap")
	return ServiceConfig{Control: "127.0.0.1:8097", Listen: []string{"192.0.2.10:2855", "[2001:db8::10]:2855"},
		TLS: &ServiceTLS{Port: 2856, MinVersion: "1.3", Callers: ServiceAuthority{PEM: callers.authority()},
			Trunks: []ServiceAuthority{{Name: "psap", PEM: psap.authority()}}}}, callers, psap
}

func TestASecureServiceConfigRoundTripsAndListensOnBothPorts(t *testing.T) {
	in, _, _ := secureService(t)
	doc, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseServiceConfig(strings.NewReader(doc))
	if err != nil || out.TLS == nil || out.TLS.Port != 2856 || len(out.TLS.Trunks) != 1 || out.TLS.Trunks[0].Name != "psap" {
		t.Fatalf("%+v %v", out.TLS, err)
	}
	if got := strings.Join(out.SecureListen(), " "); got != "192.0.2.10:2856 [2001:db8::10]:2856" {
		t.Fatalf("%q", got)
	}
	want := "[Socket]\nListenStream=192.0.2.10:2855\nListenStream=[2001:db8::10]:2855\nListenStream=192.0.2.10:2856\nListenStream=[2001:db8::10]:2856\nFreeBind=yes\n"
	if d := out.SocketDropIn(); d != want {
		t.Errorf("%q", d)
	}
	if plain := (ServiceConfig{Listen: []string{"192.0.2.10:2855"}}).SecureListen(); len(plain) != 0 {
		t.Errorf("%v", plain)
	}
}

// The renderer writes where each authority is; the apply replaces that with the authority itself. Each form is refused where the other is wanted.
func TestTheRenderedFormNamesFilesAndTheInstalledFormCarriesTheAuthorities(t *testing.T) {
	in, _, _ := secureService(t)
	tmpl := in
	tls := *in.TLS
	tls.Callers = ServiceAuthority{CAFile: "/etc/osbc/tls/callers.pem"}
	tls.Trunks = []ServiceAuthority{{Name: "psap", CAFile: "/etc/osbc/tls/psap.pem"}}
	tmpl.TLS = &tls
	if err := tmpl.ValidateTemplate(); err != nil {
		t.Errorf("the rendered form: %v", err)
	}
	if err := tmpl.Validate(); err == nil {
		t.Error("the rendered form was taken as installed")
	}
	if err := in.ValidateTemplate(); err == nil {
		t.Error("the installed form was taken as rendered")
	}
}

func TestSecureServiceConfigRefusals(t *testing.T) {
	for name, mut := range map[string]func(*ServiceConfig){
		"port 0":                         func(c *ServiceConfig) { c.TLS.Port = 0 },
		"a port below 1024":              func(c *ServiceConfig) { c.TLS.Port = 443 },
		"the plain port":                 func(c *ServiceConfig) { c.TLS.Port = 2855 },
		"the control port":               func(c *ServiceConfig) { c.TLS.Port = 8097 },
		"a version that is not one":      func(c *ServiceConfig) { c.TLS.MinVersion = "1.1" },
		"no authority of the callers":    func(c *ServiceConfig) { c.TLS.Callers = ServiceAuthority{} },
		"callers' authority with a name": func(c *ServiceConfig) { c.TLS.Callers.Name = "x" },
		"text that is no certificate":    func(c *ServiceConfig) { c.TLS.Callers.PEM = "hello" },
		"a trunk with no name":           func(c *ServiceConfig) { c.TLS.Trunks[0].Name = "" },
		"a trunk name that is not one":   func(c *ServiceConfig) { c.TLS.Trunks[0].Name = "../x" },
		"a trunk twice":                  func(c *ServiceConfig) { c.TLS.Trunks = append(c.TLS.Trunks, c.TLS.Trunks[0]) },
		"a trunk with no authority":      func(c *ServiceConfig) { c.TLS.Trunks[0].PEM = "" },
		"a file and the text":            func(c *ServiceConfig) { c.TLS.Callers.CAFile = "/etc/osbc/tls/a.pem" },
	} {
		c, _, _ := secureService(t)
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadingTheSecureSideBuildsAPoolForEachAuthority(t *testing.T) {
	c, callers, psap := secureService(t)
	dir := t.TempDir()
	writeIdentity(t, dir, newPKI(t, "relay"), "192.0.2.10")
	cfg, cp, tp, err := c.TLS.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != 0x0304 || len(cfg.Certificate.Certificate) != 1 || !cp.Equal(callers.pool) || len(tp) != 1 || !tp["psap"].Equal(psap.pool) {
		t.Fatalf("%+v %v", cfg.MinVersion, tp)
	}
	if _, _, _, err := c.TLS.Load(t.TempDir()); err == nil {
		t.Fatal("loaded with no certificate")
	}
}

// A revocation list is named by its file: the sidecar reads it as it is at each connection, so the file is not copied into the configuration.
func TestAnAuthorityMayNameItsRevocationListInBothForms(t *testing.T) {
	in, _, _ := secureService(t)
	in.TLS.Callers.CRL, in.TLS.Trunks[0].CRL = "/var/lib/osbc-crl/msrp-relay.pem", "/var/lib/osbc-crl/psap.pem"
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
	tmpl := *in.TLS
	tmpl.Callers = ServiceAuthority{CAFile: "/etc/osbc/tls/callers.pem", CRL: in.TLS.Callers.CRL}
	tmpl.Trunks = []ServiceAuthority{{Name: "psap", CAFile: "/etc/osbc/tls/psap.pem", CRL: in.TLS.Trunks[0].CRL}}
	rendered := in
	rendered.TLS = &tmpl
	doc, err := rendered.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	installed, err := Install(doc, func(path string) ([]byte, error) { return []byte(in.TLS.Callers.PEM), nil })
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseServiceConfig(strings.NewReader(installed))
	if err != nil || out.TLS.Callers.CRL != "/var/lib/osbc-crl/msrp-relay.pem" || out.TLS.Trunks[0].CRL != "/var/lib/osbc-crl/psap.pem" {
		t.Fatalf("%+v %v", out.TLS, err)
	}
	for _, bad := range []string{"psap.pem", "/var/lib/osbc-crl/../x.pem", "/var/lib/osbc-crl/psap", "/var/lib/osbc-crl/.pem", "/var/lib/osbc-crl//psap.pem"} {
		c := in
		tls := *in.TLS
		tls.Callers.CRL = bad
		c.TLS = &tls
		if err := c.Validate(); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

func TestLoadingGivesACheckForEachAuthorityWithAList(t *testing.T) {
	in, _, _ := secureService(t)
	r := in.TLS.Revocations(t.Logf)
	if r.Callers != nil || len(r.Trunks) != 0 || len(r.Lists(time.Now())) != 0 {
		t.Fatal("a check without a list")
	}
	in.TLS.Callers.CRL, in.TLS.Trunks[0].CRL = filepath.Join(t.TempDir(), "a.pem"), filepath.Join(t.TempDir(), "b.pem")
	r = in.TLS.Revocations(t.Logf)
	if r.Callers == nil || r.Trunks["psap"] == nil {
		t.Fatal("no check for a list")
	}
}

func TestARefusalForRevocationIsLoggedWithTheAuthorityAndTheSerial(t *testing.T) {
	in, _, psap := secureService(t)
	cert := psap.good("127.0.0.1")
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: time.Now()}}}, psap.cert, psap.key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "psap.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	in.TLS.Trunks[0].CRL = path
	var said []string
	trunks := in.TLS.Revocations(func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }).Trunks
	if !trunks["psap"]([]*x509.Certificate{leaf, psap.cert}) || len(said) != 1 || !strings.Contains(said[0], leaf.SerialNumber.Text(16)) || !strings.Contains(said[0], "psap") {
		t.Errorf("%q", said)
	}
}
