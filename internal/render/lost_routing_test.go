// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// lostFiles renders lostRenderConfig with the licence and a change.
func lostFiles(t *testing.T, change func(*config.Config)) Files {
	t.Helper()
	c := lostRenderConfig()
	if change != nil {
		change(&c)
	}
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func wantIn(t *testing.T, what, s string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Errorf("%s lacks %q", what, p)
		}
	}
}

// The calls wait for the sidecar in processes of their own: no process that receives SIP is ever held by a LoST server.
func TestALoSTCallIsHandedToItsOwnWorkers(t *testing.T) {
	cfg := lostFiles(t, nil)["kamailio.cfg"]
	wantIn(t, "kamailio.cfg", cfg,
		`async_workers_group="name=lost;workers=16"`, `loadmodule "sworker.so"`, `loadmodule "http_client.so"`,
		`modparam("http_client", "timeout_mode", 2)`, `modparam("http_client", "connection_timeout", 2000)`, `modparam("http_client", "httpredirect", 0)`,
		`modparam("htable", "htable", "lostw=>size=4;")`, "event_route[core:pre-routing]", `sworker_task("lost")`,
		// admission: never more calls handed over than there are workers, in places that run out by themselves
		`while ($var(i) < 16 && $var(place) == 0) {`, `route(LOST_TAKE);`,
		// sanity must not end the script by itself, and nothing without From, To and CSeq takes a place
		`modparam("sanity", "autodrop", 0)`, `if ($fu == $null || $tu == $null || $cs == $null) {`,
		`http_client_query("http://127.0.0.1:8095/v1/route"`)
	if n := strings.Count(cfg, "http_client_query("); n != 1 {
		t.Errorf("%d queries", n)
	}
	cfg = lostFiles(t, func(c *config.Config) { c.LoST.Workers = 3 })["kamailio.cfg"]
	wantIn(t, "kamailio.cfg", cfg, "name=lost;workers=3", `while ($var(i) < 3 && $var(place) == 0) {`)
	if strings.Contains(renderPlain(t), "autodrop") {
		t.Error("a configuration without lost has it")
	}
}

func TestLoSTTrunksAreRenderedWithTheirRequestURI(t *testing.T) {
	// the default trunk and a LoST trunk that no number route leads to are rendered too
	r := lostFiles(t, func(c *config.Config) {
		c.Trunks = append(c.Trunks, config.Trunk{Name: "far", Host: "198.51.100.77", Port: 5060, Transport: "tcp", LoSTURIs: []string{"sip:far@esrp.example.com"}})
	})["routes.cfg"]
	wantIn(t, "routes.cfg", r,
		`$var(rt) = "psap";`, `if ($var(lost) =~ "^far$") {`, `if ($var(lostcall) == 0) {`,
		// keep (the default): the service URN stays and a Route names the trunk
		`$avp(lrt) = "tcp";`, `t_on_branch("LOST_ROUTE");`, `$du = "sip:198.51.100.77:5060;transport=tcp";`)
	if strings.Contains(r, `"sip:911@198.51.100.77`) {
		t.Error("keep rewrites the Request-URI")
	}
	r = lostFiles(t, func(c *config.Config) { c.Trunks[1].EmergencyRequestURI = config.EmergencyURIRewrite })["routes.cfg"]
	h := hostPort(lostRenderConfig().Trunks[1])
	wantIn(t, "routes.cfg", r, `$ru = "sip:911@`+h+`";`)
	// only the emergency service becomes 911
	wantIn(t, "routes.cfg", r, `if ($var(lostcall) == 1 && $ru =~ "^urn:service:sos([.;]|$)") {`)
}

// A failover must not build a Request-URI out of the user of a service URN, which has none.
func TestFailoverLeavesAServiceURNAlone(t *testing.T) {
	cfg := lostFiles(t, func(c *config.Config) {
		c.Trunks[1].Host = "198.51.100.66"
		c.Trunks[1].Alternates = []config.Alternate{{Host: "198.51.100.88", Port: 5060}}
	})["kamailio.cfg"]
	wantIn(t, "kamailio.cfg", cfg, "route[ALT_RURI] {\n\tif ($(ru{s.substr,0,4}) =~ \"^urn:\") {\n\t\treturn;\n\t}")
}

// The sidecar is given the configuration the SBC runs, with the files of its TLS context under names of its own, in its own folder.
func TestTheSidecarsConfigurationIsRendered(t *testing.T) {
	f := lostFiles(t, func(c *config.Config) {
		c.TLSContexts = []config.TLSContext{{Name: "ecrf", CAFile: "/etc/osbc/tls/ca-of-the-county.pem", CertificateFile: "/etc/osbc/tls/me.crt", PrivateKeyFile: "/etc/osbc/tls/me.key"}}
		c.LoST.Servers, c.LoST.InsecureHTTP, c.LoST.TLSContext = []string{"https://ecrf.example.com/lost"}, false, "ecrf"
	})
	var got config.Config
	if err := json.Unmarshal([]byte(f["osbc-lost.json"]), &got); err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	want := config.TLSContext{Name: "ecrf", CAFile: "/etc/osbc/tls/lost-ca.pem", CertificateFile: "/etc/osbc/tls/lost-client.crt", PrivateKeyFile: "/etc/osbc/tls/lost-client.key"}
	if len(got.TLSContexts) != 1 || got.TLSContexts[0].CAFile != want.CAFile || got.TLSContexts[0].CertificateFile != want.CertificateFile || got.TLSContexts[0].PrivateKeyFile != want.PrivateKeyFile {
		t.Errorf("%+v", got.TLSContexts)
	}
	if got.LoST == nil || got.LoST.Servers[0] != "https://ecrf.example.com/lost" {
		t.Errorf("%+v", got.LoST)
	}
	if _, ok := lostFiles(t, nil)["osbc-lost.json"]; !ok {
		t.Error("no sidecar configuration without TLS")
	}
}

// The query is made after everything that can refuse the INVITE, and whatever ends the script gives the worker's place back.
func TestTheQueryComesAfterTheChecksAndThePlaceIsAlwaysGivenBack(t *testing.T) {
	f := lostFiles(t, nil)
	cfg := f["kamailio.cfg"]
	main := cfg[strings.Index(cfg, "\nrequest_route {"):]
	order := []string{"route(FLOOD);", `remove_hf("Route");`, "route(LOST_QUERY);", "route(DISPATCH);"}
	last := -1
	for _, p := range order {
		i := strings.Index(main, p)
		if i <= last {
			t.Errorf("%q is not after what comes before it", p)
		}
		last = i
	}
	lines := strings.Split(cfg+"\n"+f["routes.cfg"], "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) == "exit;" && (i == 0 || strings.TrimSpace(lines[i-1]) != "route(LOST_DONE);") {
			t.Errorf("line %d ends the script and keeps the place", i+1)
		}
	}
	if strings.Contains(renderPlain(t), "LOST_DONE") {
		t.Error("a configuration without lost has it")
	}
}

// With a pair, the replication listener is never handed over: its block ends before the place would be given back.
func TestTheReplicationListenerIsNotHandedOver(t *testing.T) {
	c, e := haPairConfig()
	l := lostRenderConfig()
	c.Emergency, c.LoST, c.Trunks, c.Routes = l.Emergency, l.LoST, l.Trunks, l.Routes
	e.Features = append(e.Features, license.FeatureNENA, license.FeatureLoST)
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	cfg := f["kamailio.cfg"]
	i := strings.Index(cfg, "event_route[core:pre-routing] {")
	wantIn(t, "pre-routing", cfg[i:i+600], `$rm == "KDMQ"`, "$Rp == ")
}

func renderPlain(t *testing.T) string {
	t.Helper()
	f, err := KamailioFor(emergencyConfig(), nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	return f["kamailio.cfg"]
}
