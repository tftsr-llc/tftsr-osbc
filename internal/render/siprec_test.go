// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

func siprecRenderConfig() config.Config {
	c := emergencyConfig()
	c.SIPREC = &config.SIPREC{Servers: []string{"rec1.example.com:5060", "192.0.2.20:5060"}, Mode: "parallel", Parallel: 2, TimeoutSeconds: 5}
	return c
}

func TestSIPRECNeedsTheSIPRECFeature(t *testing.T) {
	c := siprecRenderConfig()
	for name, e := range map[string]license.Entitlements{
		"free":   license.Free(),
		"others": licenseWith(license.FeatureHA, license.FeatureNENA, license.FeatureLoST),
	} {
		f, err := KamailioFor(c, e)
		if !errors.Is(err, ErrNotLicensed) || f != nil {
			t.Errorf("%s: files %d, err %v, want ErrNotLicensed and no files", name, len(f), err)
		}
	}
	if _, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureSIPREC)); err != nil {
		t.Fatalf("licensed: %v", err)
	}
}

func TestTheSIPRECServiceGetsItsOwnConfiguration(t *testing.T) {
	c := siprecRenderConfig()
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureSIPREC))
	if err != nil {
		t.Fatal(err)
	}
	doc, ok := f[SIPRECConfigFile]
	if !ok {
		t.Fatal("no configuration for the recording service")
	}
	sc, err := siprec.ParseServiceConfig(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("%v in %q", err, doc)
	}
	if sc.Mode != "parallel" || sc.Parallel != 2 || sc.TimeoutSeconds != 5 || len(sc.Servers) != 2 {
		t.Errorf("%+v", sc)
	}
	if sc.Local != c.Listen.Address+":0" || sc.FromURI != "sip:siprec@"+c.Listen.Address {
		t.Errorf("sends from %q as %q, want the first service address", sc.Local, sc.FromURI)
	}
	if sc.Pair {
		t.Error("one SBC is said to be one of a pair")
	}
	// a node of a pair must not ask the relay for a subscription to a session that may be a restored one
	h := siprecRenderConfig()
	h.HA = &config.HA{}
	if doc, err = siprecServiceConfig(h); err != nil || !strings.Contains(doc, `"pair": true`) {
		t.Errorf("a node of a pair: %v in %s", err, doc)
	}
	if sc.Control != config.SIPRECControl || sc.NG == "" || sc.Lookup != config.SIPRECLookupSocket {
		t.Errorf("%+v", sc)
	}
}

func TestWithoutTheSIPRECSectionThereIsNoServiceConfiguration(t *testing.T) {
	f, err := KamailioFor(emergencyConfig(), licenseWith(license.FeatureNENA, license.FeatureSIPREC))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f[SIPRECConfigFile]; ok {
		t.Error("a configuration for the service without the section")
	}
}

func recordScript(t *testing.T, mut func(*config.Config)) string {
	t.Helper()
	c := siprecRenderConfig()
	mut(&c)
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureSIPREC))
	if err != nil {
		t.Fatal(err)
	}
	return f["routes.cfg"] + f["kamailio.cfg"]
}

// A trunk or a routing rule that records marks the dialog; the script lists the answered calls it marked for the recording service, and clears the entry
// when the call ends. With nothing set to record, none of it is in the script.
func TestRecordMarksTheDialogAndListsTheAnsweredCall(t *testing.T) {
	for name, mut := range map[string]func(*config.Config){
		"a trunk": func(c *config.Config) { c.Trunks[0].Record = true },
		"a rule": func(c *config.Config) {
			c.Routing = []config.RoutingRule{{Name: "rec911", Prefix: "911", To: []string{c.Trunks[0].Name}, Record: true}}
		},
	} {
		a := recordScript(t, mut)
		mark := "rec"
		if name == "a rule" {
			mark = "recrule"
		}
		for _, want := range []string{
			`modparam("htable", "htable", "recq=>`,
			`$var(` + mark + `) = 1;`,
			`$dlg_var(rec) = "1";`,
			`if ($dlg_var(rec) == "1" && $dlg_var(endcall) != "1") {`,
			`$sht(recq=>$dlg_var(ckey)) = $dlg(from_tag) + " " + $dlg(callid);`,
			`$sht(recq=>$dlg_var(ckey)) = $null;`,
			`$sht(recq=>$var(ckey)) = $null;`,
			`modparam("htable", "htable", "recc=>`,
			"route[REC_KEEP] {\n	if ($dlg_var(rec) != \"1\") {\n		return;",
			`$sht(recc=>$dlg_var(ckey)|c) = $null;`,
			`$sht(recc=>$dlg_var(ckey)|t) = $null;`,
			`$sht(recc=>$var(ckey)|c) = $null;`,
			`$sht(recc=>$var(ckey)|t) = $null;`,
		} {
			if !strings.Contains(a, want) {
				t.Errorf("%s: %q is not rendered", name, want)
			}
		}
		if !strings.Contains(a, "$var(rec) = 0;") {
			t.Errorf("%s: the mark is not reset for each dispatch", name)
		}
	}
	if a := recordScript(t, func(*config.Config) {}); strings.Contains(a, "recq") || strings.Contains(a, "recc") || strings.Contains(a, "REC_KEEP") || strings.Contains(a, "$var(rec)") {
		t.Error("the script lists calls for recording though nothing records")
	}
}

// The mark never goes back: a call that moves to another trunk keeps it.
func TestTheRecordMarkOfADialogIsNeverCleared(t *testing.T) {
	a := recordScript(t, func(c *config.Config) { c.Trunks[0].Record = true })
	if strings.Contains(a, `$dlg_var(rec) = $var(rec);`) || strings.Contains(a, `$dlg_var(rec) = "0";`) {
		t.Error("the dialog's mark is overwritten by a dispatch")
	}
}

// What the list holds is the dialog's own Call-ID and From-tag, never the Call-ID of the message that confirmed it (a trunk's 200 may carry another), and a call
// that is being ended for a mismatch is not listed.
func TestTheListedCallIsTheDialogsOwnAndNotAnEndedOne(t *testing.T) {
	a := recordScript(t, func(c *config.Config) { c.Trunks[0].Record = true })
	if strings.Contains(a, "recq=>$dlg_var(ckey)) = $ci;") {
		t.Error("the listed Call-ID is that of the message")
	}
	if !strings.Contains(a, `if ($dlg_var(rec) == "1" && $dlg_var(endcall) != "1") {`) {
		t.Error("a call that is being ended is listed")
	}
}

// The mark of a rule is kept apart from the one of a trunk: a destination that is passed over (route[NEXT_TRUNK] resets the trunk's mark) does not take the
// rule's away, and a rule's mark is reset where the rules run, not in a later message.
func TestARulesRecordMarkSurvivesADestinationThatIsPassedOver(t *testing.T) {
	a := recordScript(t, func(c *config.Config) {
		c.Routing = []config.RoutingRule{{Name: "rec", Prefix: "1555", To: []string{c.Trunks[0].Name}, Record: true}}
	})
	for _, want := range []string{`$var(recrule) = 1;`, `$var(recrule) = 0;`, `if ($var(rec) == 1 || $var(recrule) == 1) {`} {
		if !strings.Contains(a, want) {
			t.Errorf("%q is not rendered", want)
		}
	}
}

// The list of the calls that are marked for recording is copied to the other node of a pair, so that the node that takes over has it; a single SBC copies nothing.
func TestTheRecordingListIsCopiedToThePeerOnAPair(t *testing.T) {
	c, e := haPairConfig()
	c.SIPREC = &config.SIPREC{Servers: []string{"rec1.example.com:5060"}}
	c.Trunks[0].Record = true
	e.Features = append(e.Features, license.FeatureNENA, license.FeatureSIPREC)
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	k := f["kamailio.cfg"]
	i := strings.Index(k, `"recq=>`)
	if i < 0 || !strings.Contains(k[i:i+120], "dmqreplicate=1;") {
		t.Fatalf("the recq table is not replicated")
	}
	if !strings.Contains(k, `"calls=>size=14;autoexpire=`) || !strings.Contains(k[strings.Index(k, `"calls=>`):][:120], "dmqreplicate=1;") {
		t.Error("the call slots are not replicated")
	}
	if !strings.Contains(k, `modparam("htable", "dmq_init_sync", 1)`) {
		t.Error("a node that restarts does not ask its peer for the tables")
	}
	single := recordScript(t, func(c *config.Config) { c.Trunks[0].Record = true })
	if strings.Contains(single, "dmqreplicate") {
		t.Error("a single SBC replicates nothing")
	}
}

// A tls transport gives the service its own copies of the files of the TLS context, by the names deploy installs them under; nothing else of the SBC's keys.
func TestTheRecordingServiceGetsTheFilesOfItsTLSContext(t *testing.T) {
	c := siprecRenderConfig()
	c.TLSContexts = []config.TLSContext{{Name: "rec", CAFile: "/etc/osbc/tls/rec-ca.pem", CertificateFile: "/etc/osbc/tls/me.crt", PrivateKeyFile: "/etc/osbc/tls/me.key"},
		{Name: "carrier", CAFile: "/etc/osbc/tls/carrier.pem", CertificateFile: "/etc/osbc/tls/carrier.crt", PrivateKeyFile: "/etc/osbc/tls/carrier.key"}}
	c.SIPREC.Transport, c.SIPREC.TLSContext = "tls", "rec"
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureSIPREC))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := siprec.ParseServiceConfig(strings.NewReader(f[SIPRECConfigFile]))
	if err != nil {
		t.Fatalf("%v in %q", err, f[SIPRECConfigFile])
	}
	if sc.Transport != "tls" || sc.CAFile != "/etc/osbc-siprec/"+SIPRECCAFile || sc.CertFile != "/etc/osbc-siprec/"+SIPRECCertFile || sc.KeyFile != "/etc/osbc-siprec/"+SIPRECKeyFile {
		t.Errorf("%+v", sc)
	}
	if strings.Contains(f[SIPRECConfigFile], "carrier") || strings.Contains(f[SIPRECConfigFile], "/etc/osbc/tls") {
		t.Errorf("the document names files of the SBC: %s", f[SIPRECConfigFile])
	}
	// a context with no identity: no certificate is named
	c.TLSContexts[0].CertificateFile, c.TLSContexts[0].PrivateKeyFile = "", ""
	f, err = KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureSIPREC))
	if err != nil {
		t.Fatal(err)
	}
	if sc, _ = siprec.ParseServiceConfig(strings.NewReader(f[SIPRECConfigFile])); sc.CertFile != "" || sc.KeyFile != "" || sc.CAFile == "" {
		t.Errorf("%+v", sc)
	}
	// tcp: no files
	c.SIPREC.Transport, c.SIPREC.TLSContext = "tcp", ""
	f, err = KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureSIPREC))
	if err != nil {
		t.Fatal(err)
	}
	if sc, _ = siprec.ParseServiceConfig(strings.NewReader(f[SIPRECConfigFile])); sc.Transport != "tcp" || sc.CAFile != "" {
		t.Errorf("%+v", sc)
	}
}
