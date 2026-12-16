// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

func msrpsRenderConfig() config.Config {
	c := msrpRenderConfig()
	c.TLSContexts = append(c.TLSContexts,
		config.TLSContext{Name: "msrp-relay", CertificateFile: "/etc/osbc/tls/msrp.crt", PrivateKeyFile: "/etc/osbc/tls/msrp.key", CAFile: "/etc/osbc/tls/msrp-callers.pem", MinVersion: "1.3"},
		config.TLSContext{Name: "carrier-msrp", CAFile: "/etc/osbc/tls/carrier-msrp-ca.pem"})
	c.MSRP.TLSContext = "msrp-relay"
	c.Trunks[0].MSRPTLSContext = "carrier-msrp"
	return c
}

func TestTheSidecarIsToldItsSecureSide(t *testing.T) {
	doc := msrpFiles(t, msrpsRenderConfig())[MSRPConfigFile]
	sc := msrpTemplate(t, doc)
	if sc.TLS == nil || sc.TLS.Port != 2856 || sc.TLS.MinVersion != "1.3" || sc.TLS.Callers.CAFile != "/etc/osbc/tls/msrp-callers.pem" ||
		len(sc.TLS.Trunks) != 1 || sc.TLS.Trunks[0] != (msrp.ServiceAuthority{Name: "carrier-msrp", CAFile: "/etc/osbc/tls/carrier-msrp-ca.pem"}) {
		t.Errorf("%+v", sc.TLS)
	}
	// no key or certificate is named: the sidecar loads its own copies from beside the file
	for _, bad := range []string{"msrp.key", "msrp.crt"} {
		if strings.Contains(doc, bad) {
			t.Errorf("%q is in %q", bad, doc)
		}
	}
	if plain := msrpTemplate(t, msrpFiles(t, msrpRenderConfig())[MSRPConfigFile]); plain.TLS != nil {
		t.Errorf("a secure side without one: %+v", plain.TLS)
	}
}

func TestTheSecureMSRPPortIsLetInOnlyWithTheSecureSide(t *testing.T) {
	cfg := nicConfig()
	cfg.Emergency = &config.Emergency{Numbers: []string{"911"}}
	cfg.MSRP = &config.MSRP{}
	cfg.Trunks[0].MSRP = true
	files, err := KamailioFor(cfg, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	if c := chainOf(t, files["osbc.nft"], "eno3.100"); strings.Contains(c, "2856") {
		t.Errorf("open without the secure side:\n%s", c)
	}
	cfg.TLSContexts = append(cfg.TLSContexts, config.TLSContext{Name: "msrp-relay", CertificateFile: "/etc/osbc/tls/msrp.crt", PrivateKeyFile: "/etc/osbc/tls/msrp.key", CAFile: "/etc/osbc/tls/msrp-callers.pem"})
	cfg.MSRP.TLSContext = "msrp-relay"
	files, err = KamailioFor(cfg, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	c := chainOf(t, files["osbc.nft"], "eno3.100")
	for _, want := range []string{"ip daddr { 192.0.2.10 } tcp dport 2855 accept", "ip daddr { 192.0.2.10 } tcp dport 2856 accept"} {
		if !strings.Contains(c, want) {
			t.Errorf("no %q:\n%s", want, c)
		}
	}
}

func TestTheScriptTellsTheRelayWhichAuthorityTheTrunkHas(t *testing.T) {
	c := msrpsRenderConfig()
	c.Trunks[1].MSRP = true
	c.Trunks[1].Host, c.Trunks[1].Sources = "198.51.100.30", nil
	all := msrpFiles(t, c)
	script := all["kamailio.cfg"] + all["routes.cfg"]
	for _, want := range []string{
		`$var(msrptls) = "carrier-msrp";`,
		`$var(msrptls) = "";`,
		`X-Trunk-TLS: " + $var(msrptls)`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("no %q", want)
		}
	}
	// a plain trunk after a secure one must not keep the context: every flagged trunk sets the variable
	if n, m := strings.Count(script, "$var(msrpok) = 1;"), strings.Count(script, "$var(msrptls) = "); m < n+1 {
		t.Errorf("%d flagged trunk blocks, %d settings of the context", n, m)
	}
	plain := msrpFiles(t, msrpRenderConfig())
	if s := plain["kamailio.cfg"] + plain["routes.cfg"]; strings.Contains(s, "X-Trunk-TLS") || strings.Contains(s, "msrptls") {
		t.Error("MSRPS in a script with no secure side")
	}
}

// msrpTemplate reads the rendered document of the sidecar, which names the files of the authorities.
func msrpTemplate(t *testing.T, doc string) msrp.ServiceConfig {
	t.Helper()
	var sc msrp.ServiceConfig
	d := json.NewDecoder(strings.NewReader(doc))
	d.DisallowUnknownFields()
	if err := d.Decode(&sc); err != nil {
		t.Fatalf("%v in %q", err, doc)
	}
	if err := sc.ValidateTemplate(); err != nil {
		t.Fatalf("%v in %q", err, doc)
	}
	return sc
}

// The relay reads the lists where osbc-crl keeps them; only a context with addresses for lists names one, and whether a list is there yet changes nothing.
func TestTheSidecarIsToldWhereTheRevocationListsAreKept(t *testing.T) {
	c := msrpsRenderConfig()
	for i := range c.TLSContexts {
		if c.TLSContexts[i].Name == "carrier-msrp" {
			c.TLSContexts[i].CRLURLs = []string{"http://crl.example.com/a.crl"}
		}
	}
	sc := msrpTemplate(t, msrpFiles(t, c)[MSRPConfigFile])
	if sc.TLS.Callers.CRL != "" || sc.TLS.Trunks[0].CRL != "/var/lib/osbc-crl/carrier-msrp.pem" {
		t.Errorf("%+v", sc.TLS)
	}
	for i := range c.TLSContexts {
		if c.TLSContexts[i].Name == "msrp-relay" {
			c.TLSContexts[i].CRLURLs = []string{"http://crl.example.com/b.crl"}
		}
	}
	if sc := msrpTemplate(t, msrpFiles(t, c)[MSRPConfigFile]); sc.TLS.Callers.CRL != "/var/lib/osbc-crl/msrp-relay.pem" {
		t.Errorf("%+v", sc.TLS)
	}
}

func TestTheSidecarIsToldItsFileTypes(t *testing.T) {
	c := msrpRenderConfig()
	if sc := msrpTemplate(t, msrpFiles(t, c)[MSRPConfigFile]); len(sc.FileTypes) != 0 || sc.MaxFileBytes != 0 {
		t.Errorf("files without asking: %+v", sc)
	}
	c.MSRP.Files = &config.MSRPFiles{ContentTypes: []string{"image/jpeg"}, MaxBytes: 5 << 20, BytesPerSecond: 1 << 17, TotalBytesPerSecond: 1 << 22}
	sc := msrpTemplate(t, msrpFiles(t, c)[MSRPConfigFile])
	if len(sc.FileTypes) != 1 || sc.FileTypes[0] != "image/jpeg" || sc.MaxFileBytes != 5<<20 || sc.FileBytesPerSecond != 1<<17 || sc.FileBytesPerSecondAll != 1<<22 {
		t.Errorf("%+v", sc)
	}
}
