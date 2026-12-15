// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// routeBody is the text of a route of routes.cfg.
func routeBody(t *testing.T, f Files, name string) string {
	t.Helper()
	_, after, ok := strings.Cut(f["routes.cfg"], "\nroute["+name+"] {\n")
	if !ok {
		t.Fatalf("no route[%s]", name)
	}
	body, _, ok := strings.Cut(after, "\n}\n")
	if !ok {
		t.Fatalf("route[%s] does not end", name)
	}
	return body
}

func TestExplicitRulesAreTestedBeforeTheTables(t *testing.T) {
	c := base()
	c.Classification = []config.ClassificationRule{
		{Name: "block-one", Action: config.ClassReject, Sources: []string{"203.0.113.99"}, Transport: "udp"},
		{Name: "lab", Action: config.ClassAllow, Sources: []string{"198.51.100.0/24", "198.18.0.7"}, LocalAddress: "192.0.2.10"},
	}
	f := mustRender(t, c)
	body := routeBody(t, f, "SRC_TRUSTED")
	first := `if ($pr == "udp" && ($si == "203.0.113.99")) {` + "\n\t\t$var(trusted) = 0;\n\t\treturn;\n\t}"
	second := `if ($Ri == "192.0.2.10" && (is_in_subnet($si, "198.51.100.0/24") || $si == "198.18.0.7")) {` + "\n\t\t$var(trusted) = 1;\n\t\treturn;\n\t}"
	i, j, k := strings.Index(body, first), strings.Index(body, second), strings.Index(body, "$sht(trusted=>$si)")
	if i < 0 || j < 0 || k < 0 || i >= j || j >= k {
		t.Errorf("rules at %d and %d, table at %d:\n%s", i, j, k, body)
	}
	// an explicit source is not entered in the table of trusted addresses: its conditions would be lost
	for _, a := range []string{"203.0.113.99", "198.18.0.7"} {
		if strings.Contains(f["routes.cfg"], "$sht(trusted=>"+a+")") {
			t.Errorf("%s is in the trusted table", a)
		}
	}
	if strings.Contains(f["routes.cfg"], "CLASSPEER") {
		t.Error("a certificate check without a rule that needs one")
	}
}

func TestAPeerNameRuleReadsTheVerifiedCertificate(t *testing.T) {
	c := base()
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
	c.TLSContexts = []config.TLSContext{{Name: "server", CertificateFile: "/etc/osbc/tls/s.crt", PrivateKeyFile: "/etc/osbc/tls/s.key", CAFile: "/etc/osbc/tls/ca.pem", VerifyClient: "optional"}}
	c.Classification = []config.ClassificationRule{
		{Name: "by-name", Action: config.ClassAllow, TLSPeerName: "ESRP.example.gov"},
		{Name: "by-ip", Action: config.ClassAllow, TLSPeerName: "198.51.100.8"},
	}
	f := mustRender(t, c)
	body := routeBody(t, f, "SRC_TRUSTED")
	for _, want := range []string{
		"if ($pr == \"tls\") {\n\t\t$var(cn) = \"esrp.example.gov\";\n\t\troute(CLASSPEER);\n\t\tif ($var(cnameok) == 1) {\n\t\t\t$var(trusted) = 1;\n\t\t\treturn;\n\t\t}\n\t}",
		"$var(cn) = \"198.51.100.8\";\n\t\troute(CLASSPEERIP);",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("want %q in\n%s", want, body)
		}
	}
	peer := routeBody(t, f, "CLASSPEER")
	for _, want := range []string{"$tls_peer_verified != 1", "tls_peer_san_hostname[$var(ci)]", "tls_peer_subject_cn"} {
		if !strings.Contains(peer, want) {
			t.Errorf("want %q in route[CLASSPEER]:\n%s", want, peer)
		}
	}
	if ip := routeBody(t, f, "CLASSPEERIP"); !strings.Contains(ip, "$tls_peer_verified != 1") || !strings.Contains(ip, "tls_peer_san_ip[$var(ci)]") {
		t.Errorf("route[CLASSPEERIP]:\n%s", ip)
	}
}

// An IPv6 /32 is a range of 2^96 addresses, not one: it must stay a range wherever a source is written into the script.
func TestAnIPv6SlashThirtyTwoStaysARange(t *testing.T) {
	c := baseV6()
	c.Emergency = &config.Emergency{TrustedFrom: config.EmergencyFromTrunksAndAllowed}
	c.Security.AllowedSources = []string{"2001:db8::/48"}
	allowed := mustRender(t, c)
	for _, want := range []string{`is_in_subnet($si, "2001:db8::/48")`} {
		if !strings.Contains(routeBody(t, allowed, "SRC_TRUSTED"), want) {
			t.Errorf("control: want %q", want)
		}
	}
	c.Emergency = nil
	c.Security.AllowedSources = []string{"2001:db8::/32"}
	c.Classification = []config.ClassificationRule{{Name: "block", Action: config.ClassReject, Sources: []string{"2001:dba::/32", "2001:db9::7/128"}}}
	f := mustRender(t, c)
	body := routeBody(t, f, "SRC_TRUSTED")
	// the order of the two sources is the order written
	for _, want := range []string{`(is_in_subnet($si, "2001:dba::/32") || $si == "2001:db9::7")`, `is_in_subnet($si, "2001:db8::/32")`} {
		if !strings.Contains(body, want) {
			t.Errorf("want %q in\n%s", want, body)
		}
	}
	if strings.Contains(f["routes.cfg"], "$sht(trusted=>2001:db8::)") {
		t.Error("the range 2001:db8::/32 was entered in the table as one address")
	}
}
