// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMonitoringIsOptionalAndEmptyMeansNoGrafana(t *testing.T) {
	c := valid()
	if c.Monitoring != nil {
		t.Fatal("monitoring must be absent by default")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.Monitoring.GrafanaOrigin(); got != "" {
		t.Errorf("origin of nothing: %q", got)
	}
	c.Monitoring = &Monitoring{}
	if err := c.Validate(); err != nil {
		t.Fatalf("the empty section: %v", err)
	}
	if c.Monitoring.GrafanaBase() != "" || c.Monitoring.GrafanaOrigin() != "" {
		t.Error("an empty section names a Grafana")
	}
}

func TestMonitoringAcceptsHTTPSAndLocalHTTP(t *testing.T) {
	for url, want := range map[string][2]string{
		"https://grafana.example.com":            {"https://grafana.example.com", "https://grafana.example.com"},
		"https://grafana.example.com/":           {"https://grafana.example.com", "https://grafana.example.com"},
		"https://grafana.example.com:3000":       {"https://grafana.example.com:3000", "https://grafana.example.com:3000"},
		"https://grafana.example.com/grafana":    {"https://grafana.example.com/grafana", "https://grafana.example.com"},
		"https://grafana.example.com/a/b-c_d.e/": {"https://grafana.example.com/a/b-c_d.e", "https://grafana.example.com"},
		"https://198.51.100.20:3000":             {"https://198.51.100.20:3000", "https://198.51.100.20:3000"},
		"https://[2001:db8::5]:3000/g":           {"https://[2001:db8::5]:3000/g", "https://[2001:db8::5]:3000"},
		"http://localhost:3000":                  {"http://localhost:3000", "http://localhost:3000"},
		"http://127.0.0.1:3000/g":                {"http://127.0.0.1:3000/g", "http://127.0.0.1:3000"},
		"http://[::1]:3000":                      {"http://[::1]:3000", "http://[::1]:3000"},
		"https://GRAFANA.example.com":            {"https://grafana.example.com", "https://grafana.example.com"},
	} {
		c := valid()
		c.Monitoring = &Monitoring{GrafanaURL: url}
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", url, err)
			continue
		}
		if got := c.Monitoring.GrafanaBase(); got != want[0] {
			t.Errorf("%s: base %q, want %q", url, got, want[0])
		}
		if got := c.Monitoring.GrafanaOrigin(); got != want[1] {
			t.Errorf("%s: origin %q, want %q", url, got, want[1])
		}
	}
}

func TestMonitoringRefusesAnythingButAPlainGrafanaAddress(t *testing.T) {
	for name, url := range map[string]string{ //nolint:gosec // addresses that must be refused, one with a user:password in it
		"plain http on a remote host":  "http://grafana.example.com",
		"http on a private address":    "http://10.0.0.5:3000",
		"other scheme":                 "ftp://grafana.example.com",
		"javascript":                   "javascript:alert(1)",
		"data":                         "data:text/html,x",
		"no scheme":                    "grafana.example.com",
		"scheme relative":              "//grafana.example.com",
		"credentials":                  "https://user:pw@grafana.example.com",
		"user only":                    "https://user@grafana.example.com",
		"query":                        "https://grafana.example.com/?x=1",
		"fragment":                     "https://grafana.example.com/#x",
		"empty host":                   "https://",
		"wildcard host":                "https://*.example.com",
		"wildcard path":                "https://grafana.example.com/*",
		"semicolon, a second policy":   "https://grafana.example.com; script-src *",
		"space":                        "https://grafana.example.com /x",
		"newline":                      "https://grafana.example.com\nX: y",
		"quote":                        "https://grafana.example.com/\"",
		"dot dot":                      "https://grafana.example.com/../x",
		"dot":                          "https://grafana.example.com/./x",
		"double slash":                 "https://grafana.example.com//x",
		"percent":                      "https://grafana.example.com/%2e%2e/x",
		"backslash":                    "https://grafana.example.com\\x",
		"port zero":                    "https://grafana.example.com:0",
		"port too high":                "https://grafana.example.com:70000",
		"a colon and no port":          "https://grafana.example.com:",
		"a colon and no port, IPv6":    "https://[2001:db8::5]:",
		"port with a leading zero":     "https://grafana.example.com:08443",
		"port 0443":                    "https://grafana.example.com:0443",
		"port 0080, IPv6":              "http://[::1]:0080",
		"port not a number":            "https://grafana.example.com:abc",
		"unspecified address":          "https://0.0.0.0:3000",
		"multicast":                    "https://224.0.0.1",
		"a last label of digits":       "https://grafana.1.2.3",
		"underscore in the name":       "https://gra_fana.example.com",
		"localhost over a remote form": "http://localhost.example.com",
		"too long":                     "https://grafana.example.com/" + strings.Repeat("a", 300),
		"a tab":                        "https://grafana.example.com\t",
		"upper scheme is not fine":     "HTTP://grafana.example.com",
	} {
		c := valid()
		c.Monitoring = &Monitoring{GrafanaURL: url}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "grafana_url") {
			t.Errorf("%s (%q): %v", name, url, err)
		}
	}
}

func TestMonitoringTakesOnlyItsOwnField(t *testing.T) {
	base := `{"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.10"]},`
	c, err := Parse(strings.NewReader(base + `"monitoring":{"grafana_url":"https://g.example.com"}}`))
	if err != nil || c.Monitoring == nil || c.Monitoring.GrafanaURL != "https://g.example.com" {
		t.Fatalf("%v %+v", err, c.Monitoring)
	}
	if _, err := Parse(strings.NewReader(base + `"monitoring":{"grafana":"https://g.example.com"}}`)); err == nil {
		t.Error("an unknown field of the monitoring section was accepted")
	}
}

func TestMonitoringIsThePairsAndSurvivesTheSplit(t *testing.T) {
	c := valid()
	c.Monitoring = &Monitoring{GrafanaURL: "https://g.example.com"}
	s, l, err := Split(c)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s)
	if !strings.Contains(string(b), `"grafana_url":"https://g.example.com"`) {
		t.Errorf("the shared part lost it: %s", b)
	}
	back, err := Join(s, l)
	if err != nil || back.Monitoring == nil || back.Monitoring.GrafanaURL != "https://g.example.com" {
		t.Errorf("%v %+v", err, back.Monitoring)
	}
}

func TestMonitoringHasADocumentedFieldAndAnExample(t *testing.T) {
	for _, k := range []string{"monitoring", "monitoring.grafana_url", "monitoring.demo_history"} {
		d, ok := fieldDocs[k]
		if !ok || d.Help == "" || d.Example == "" {
			t.Errorf("%s: %+v %v", k, d, ok)
		}
	}
}

func TestDemoHistoryIsAnOffByDefaultSwitchOfTheMonitoringSection(t *testing.T) {
	var none *Monitoring
	if none.DemoHistoryOn() || (&Monitoring{}).DemoHistoryOn() {
		t.Error("on by default")
	}
	base := `{"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.10"]},`
	c, err := Parse(strings.NewReader(base + `"monitoring":{"demo_history":true}}`))
	if err != nil || !c.Monitoring.DemoHistoryOn() || c.Monitoring.GrafanaBase() != "" {
		t.Fatalf("%v %+v", err, c.Monitoring)
	}
	if _, err := Parse(strings.NewReader(base + `"monitoring":{"demo_history":"yes"}}`)); err == nil {
		t.Error("a text was accepted for a switch")
	}
	// it is the pair's, and it survives the split
	s, l, err := Split(c)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s)
	if !strings.Contains(string(b), `"demo_history":true`) {
		t.Errorf("the shared part lost it: %s", b)
	}
	back, err := Join(s, l)
	if err != nil || !back.Monitoring.DemoHistoryOn() {
		t.Errorf("%v %+v", err, back.Monitoring)
	}
	// off is left out of the encoding
	b, _ = json.Marshal(Monitoring{GrafanaURL: "https://g.example.com"})
	if strings.Contains(string(b), "demo_history") {
		t.Errorf("%s", b)
	}
}

func TestDemoHistoryIsWarnedAboutInItsHelp(t *testing.T) {
	d := fieldDocs["monitoring.demo_history"]
	for _, w := range []string{"example", "not measured", "off"} {
		if !strings.Contains(strings.ToLower(d.Help), w) {
			t.Errorf("the help does not say %q: %s", w, d.Help)
		}
	}
	if d.Example != "false" && d.Example != "true" {
		t.Errorf("example %q", d.Example)
	}
}
