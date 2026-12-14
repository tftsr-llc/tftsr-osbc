// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func i3RenderConfig() config.Config {
	c := emergencyConfig()
	c.TLSContexts = []config.TLSContext{{Name: "logs", CAFile: "/etc/osbc/tls/logs-ca.pem", CertificateFile: "/etc/osbc/tls/logs.crt", PrivateKeyFile: "/etc/osbc/tls/logs.key"}}
	c.I3Logging = &config.I3Logging{ElementID: "sbc1.example.com", AgencyID: "county.example.org", TLSContext: "logs",
		Servers: []config.I3LogServer{{URL: "https://log1.example.com/i3"}, {URL: "https://log2.example.com/i3"}}}
	return c
}

func TestI3LoggingNeedsTheNENAAndLoSTFeatures(t *testing.T) {
	c := i3RenderConfig()
	for name, e := range map[string]license.Entitlements{
		"free":      license.Free(),
		"nena only": licenseWith(license.FeatureNENA),
		"lost only": licenseWith(license.FeatureLoST),
		"others":    licenseWith(license.FeatureHA, license.FeatureSIPREC),
	} {
		f, err := KamailioFor(c, e)
		if !errors.Is(err, ErrNotLicensed) || f != nil {
			t.Errorf("%s: files %d, err %v, want ErrNotLicensed and no files", name, len(f), err)
		}
	}
	_, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err == nil || !strings.Contains(err.Error(), `"lost"`) {
		t.Errorf("the refusal does not name the lost feature: %v", err)
	}
}

// The section renders with both features. Slice 4 makes the emergency call and incident identifiers; the events themselves come in later slices.
func TestI3LoggingRendersWithBothFeatures(t *testing.T) {
	f, err := KamailioFor(i3RenderConfig(), licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil || f["kamailio.cfg"] == "" {
		t.Fatalf("files %d, err %v", len(f), err)
	}
}

func i3Script(t *testing.T) string {
	t.Helper()
	f, err := KamailioFor(i3RenderConfig(), licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	return f["kamailio.cfg"]
}

// routeText is the body of route[name] up to the next top-level route.
func routeText(t *testing.T, k, name string) string {
	t.Helper()
	i := strings.Index(k, "route["+name+"] {")
	if i < 0 {
		t.Fatalf("no route[%s]", name)
	}
	rest := k[i:]
	if j := strings.Index(rest, "\n}\n"); j > 0 {
		return rest[:j]
	}
	return rest
}

func TestI3IdentifiersAreMadeForEmergencyCallsOnly(t *testing.T) {
	k := i3Script(t)
	r := routeText(t, k, "I3_IDS")
	for _, want := range []string{
		"sbc1.example.com", "emergency-CallId", "emergency-IncidentId", "urn:emergency:uid:callid:", "urn:emergency:uid:incidentid:", "append_hf(",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("route[I3_IDS] lacks %q", want)
		}
	}
	// called for emergency calls and test calls only, before the call is dispatched
	re := regexp.MustCompile(`(?s)if \(\$var\(emerg\) == 1 \|\| \$var\(i3test\) == 1\) \{\s*route\(I3_IDS\);\s*\}.*route\(DISPATCH\);`)
	if !re.MatchString(k) {
		t.Error("route(I3_IDS) is not called under $var(emerg) or $var(i3test) before route(DISPATCH)")
	}
}

// A test call (urn:service:test.sos) gets identifiers too, only from a source that may mark emergency calls. The flag is cleared for every request.
func TestI3TestCallsGetIdentifiersFromAnEligibleSourceOnly(t *testing.T) {
	k := i3Script(t)
	re := regexp.MustCompile(`(?s)\$var\(i3test\) = 0;\s*if \(\$\(ru\{s\.tolower\}\) =~ "\^urn:service:test\[\.\]sos\(\[\.\]\[a-z0-9_\.-\]\+\)\?\(;\.\*\)\?\$"\) \{\s*route\(EMERG_SRC\);\s*\$var\(i3test\) = \$var\(esrc\);\s*\}`)
	if !re.MatchString(k) {
		t.Error("a test call is not marked for identifiers from an eligible source only")
	}
}

// A valid identifier that arrives is kept (nothing is added for it); a missing one is added. The made identifier is 10 to 32 characters.
func TestI3IdentifierRulesInTheScript(t *testing.T) {
	r := routeText(t, i3Script(t), "I3_IDS")
	if !strings.Contains(r, "{10,32}") {
		t.Error("the valid length of an identifier (10 to 32) is not checked")
	}
	if !strings.Contains(r, "s.md5") || !strings.Contains(r, "s.substr,0,24") {
		t.Error("the made identifier is not a 24 character digest of the call")
	}
	for _, want := range []string{"$var(i3c)", "$var(i3i)"} {
		if !strings.Contains(r, want) {
			t.Errorf("route[I3_IDS] does not keep %s for the later routes", want)
		}
	}
}

// With i3 logging the LoST query is told the identifiers the script settled on (arrived and valid, or made), not whatever the header held.
func TestTheLoSTQueryUsesTheSettledIdentifiers(t *testing.T) {
	c := lostRenderConfig()
	c.TLSContexts = i3RenderConfig().TLSContexts
	c.I3Logging = i3RenderConfig().I3Logging
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	r := routeText(t, f["kamailio.cfg"], "LOST_QUERY")
	if !strings.Contains(r, `"\r\nLost-Call-Id: " + $var(i3c)`) || !strings.Contains(r, `"\r\nLost-Incident-Id: " + $var(i3i)`) {
		t.Errorf("LOST_QUERY does not send the settled identifiers:\n%s", r)
	}
}

// Without the section nothing of it is rendered.
func TestNoI3ScriptWithoutTheSection(t *testing.T) {
	f, err := KamailioFor(emergencyConfig(), licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f["kamailio.cfg"], "I3_IDS") || strings.Contains(f["kamailio.cfg"], "$var(i3c)") {
		t.Error("the i3 identifiers appear in a render without i3_logging")
	}
}

func TestAnInvalidI3LoggingSectionIsInvalidFirst(t *testing.T) {
	c := i3RenderConfig()
	c.I3Logging.ElementID = ""
	if _, err := Kamailio(c); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

// Without the section the render is the same whatever the license holds.
func TestWithoutAnI3LoggingSectionTheRenderIsUnchanged(t *testing.T) {
	c := emergencyConfig()
	plain, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	both, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != len(both) {
		t.Fatalf("%d files, then %d", len(plain), len(both))
	}
	for name, content := range plain {
		if both[name] != content {
			t.Errorf("%s differs", name)
		}
	}
}

// Script variables outlive the message in a worker: another call's identifiers must not reach a call that makes none (a test call, a retransmission).
func TestI3IdentifiersAreResetForEveryRequest(t *testing.T) {
	k := i3Script(t)
	k = strings.Replace(k, routeText(t, k, "I3_IDS"), "", 1) // the route's own reset does not count
	call := strings.Index(k, "route(I3_IDS);")
	if call < 0 {
		t.Fatal("route(I3_IDS) is not called")
	}
	head := k[:call]
	if !strings.Contains(head, `$var(i3c) = "";`) || !strings.Contains(head, `$var(i3i) = "";`) {
		t.Error("$var(i3c) and $var(i3i) are not reset in the request route, ahead of the call")
	}
}

// An identifier that names this element is not accepted from a caller: it is made here. The purpose parameter ends at ; , or the end, wherever it stands.
// The element is written in lower case, as i3log.MakeURN does, and an identifier is 10 to 32 alphanumerics.
func TestI3IdentifierFormatMatchesTheLibrary(t *testing.T) {
	c := i3RenderConfig()
	c.I3Logging.ElementID = "SBC1.Example.COM"
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	r := routeText(t, f["kamailio.cfg"], "I3_IDS")
	if !strings.Contains(r, ":sbc1.example.com\"") || strings.Contains(r, "SBC1") {
		t.Error("the element is not written in lower case")
	}
	if strings.Contains(r, "[A-Za-z0-9._-]{10,32}") || !strings.Contains(r, ":[A-Za-z0-9]{10,32}:") {
		t.Error("an identifier is not 10 to 32 alphanumerics")
	}
}

func TestI3AcceptedIdentifierRules(t *testing.T) {
	r := routeText(t, i3Script(t), "I3_IDS")
	if !strings.Contains(r, ":sbc1[.]example[.]com$") {
		t.Error("an arrived identifier of this element is not refused (compared in lower case)")
	}
	if !strings.Contains(r, "emergency-CallId[[:space:]]*(;|,|$)") || !strings.Contains(r, "emergency-IncidentId[[:space:]]*(;|,|$)") {
		t.Error("the purpose parameter has no end boundary")
	}
	if !strings.Contains(r, `$(ci{s.len})`) || !strings.Contains(r, `$(ft{s.len})`) {
		t.Error("the digest input does not carry the lengths of the Call-ID and the From-tag")
	}
	if !strings.Contains(r, "LOG_OK") {
		t.Error("a malformed identifier is not logged")
	}
}

// In Kamailio an expression takes the type of its left operand: an integer first makes "+" an addition that fails and leaves the variable as it was.
func TestI3DigestInputStartsWithAString(t *testing.T) {
	r := routeText(t, i3Script(t), "I3_IDS")
	if strings.Contains(r, "$var(raw) = $(") {
		t.Error("the digest input starts with an integer expression")
	}
	if n := strings.Count(r, `$var(raw) = "" + $(ci{s.len})`); n != 2 {
		t.Errorf("%d digest inputs start with a string, want 2", n)
	}
}

// A value too big for re.subst fails the assignment and leaves the variable as it was: it is cleared first.
func TestI3SubstResultIsClearedFirst(t *testing.T) {
	r := routeText(t, i3Script(t), "I3_IDS")
	if n := strings.Count(r, "$var(x) = \"\";\n\t\t\t$var(x) = $(var(ci){re.subst"); n != 2 {
		t.Errorf("%d re.subst are preceded by a reset of $var(x), want 2", n)
	}
}
