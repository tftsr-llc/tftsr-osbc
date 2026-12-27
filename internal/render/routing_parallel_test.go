// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// forked is routedByRules() with the rule for 311 ringing its two trunks at once.
func forked() config.Config {
	c := routedByRules()
	c.Routing[2].To = []string{"psap", "spare"}
	c.Routing[2].Mode = config.RoutingParallel
	return c
}

// A configuration with no parallel rule renders no fork code at all: what runs on a pair today does not change.
func TestNoParallelRuleMeansNoForkCode(t *testing.T) {
	for name, c := range map[string]config.Config{"rules": routedByRules(), "serial list": failingOver()} {
		for file, body := range mustRender(t, c) {
			if strings.Contains(body, "FORK_") || strings.Contains(body, "$var(fork)") || strings.Contains(body, "fkl") {
				t.Errorf("%s: %s names the fork", name, file)
			}
		}
	}
}

func TestAParallelRuleMarksTheCallAndNamesTheOthers(t *testing.T) {
	body := routeBody(t, mustRender(t, forked()), "DISPATCH")
	inOrder(t, body,
		"$var(fork) = 0;",
		"# routing rule n11\n\tif ($var(found) == 0 && $var(sos) == 0 && $var(num) =~ \"^311[0-9]*$\") {\n\t\t$var(rt) = \"psap\";\n\t\t$var(rn1) = \"spare\";\n\t\t$var(fork) = 1;\n\t\t$var(found) = 1;",
	)
	if strings.Contains(body, "# routing rule n11\n\tif ($var(found) == 0 && $var(sos) == 0 && $var(num) =~ \"^311[0-9]*$\") {\n\t\t$var(rt) = \"psap\";\n\t\t$var(rn1) = \"spare\";\n\t\t$var(rset)") {
		t.Error("a parallel rule has a list of replies that move the call on")
	}
}

// The tm module of the SBC is the patched one (packaging/kamailio): a first provisional reply of a branch that arrives as another answers is recorded by it and the
// branch is cancelled, so the script neither makes a reply wait nor cancels the branches again at the
// ACK: a cancel asked for while the first reply of such a branch is being handled makes tm throw that reply away.
func TestAForkUsesThePatchedTransactionModuleAndNeverWaits(t *testing.T) {
	for name, c := range map[string]config.Config{"fork": forked(), "no fork": base()} {
		cfg := mustRender(t, c)["kamailio.cfg"]
		if !strings.Contains(cfg, "\nloadmodule \"/usr/lib64/osbc/kamailio/tm.so\"\n") || strings.Contains(cfg, `loadmodule "tm.so"`) {
			t.Errorf("%s: the patched tm module is not the one loaded", name)
		}
		for _, no := range []string{"FORK_LATE_RING", "forklate", "usleep", "cfgutils", "t_cancel_callid", "fkcx"} {
			if strings.Contains(cfg, no) {
				t.Errorf("%s: the configuration still has %s", name, no)
			}
		}
	}
}

// An emergency call never takes a parallel rule: the rule cannot name an emergency number, so it carries the test for it.
func TestAParallelRuleNeverTakesAnEmergencyCall(t *testing.T) {
	body := routeBody(t, mustRender(t, forked()), "DISPATCH")
	if !strings.Contains(body, "# routing rule n11\n\tif ($var(found) == 0 && $var(sos) == 0 &&") {
		t.Errorf("no emergency test in\n%s", body)
	}
}

func TestTheForkIsSetUpBeforeTheCallIsRelayed(t *testing.T) {
	f := mustRender(t, forked())
	main := f["routes.cfg"]
	if !strings.Contains(main, "route[FORK_BRANCHES] {") {
		t.Fatal("no route[FORK_BRANCHES]")
	}
	cfg := f["kamailio.cfg"]
	inOrder(t, cfg, "route(DISPATCH);", "if ($var(fork) == 1) {\n\t\tif (has_body(\"application/sdp\")) {\n\t\t\troute(FORK_BRANCHES);", "route(RELAY);")
	// the destinations of a fork are not the serial move's: the call must not keep a list to move along
	if strings.Contains(cfg, "if ($var(rn1) =~ \".\") {\n\t\t$dlg_var(rn1)") {
		t.Error("a forked call keeps its destinations as a list to move along")
	}
	fork := block(t, main, "route[FORK_BRANCHES] {")
	for _, want := range []string{"route(DISPATCH_ALT);", "append_branch(\"$ru\");", "$var(fk_du) = $du;", "$du = $var(fk_du);"} {
		if !strings.Contains(fork, want) {
			t.Errorf("want %q in\n%s", want, fork)
		}
	}
	// the setup of the destination that follows is the one that moves a call on
	if alt := block(t, main, "route[DISPATCH_ALT] {"); !strings.Contains(alt, "# trunk spare\n") {
		t.Errorf("no setup of the second destination in\n%s", alt)
	}
}

// A call that carries a strong emergency marker from a source that may not mark is still not ended to make room for another, and is not forked either:
// with the emergency class on, the test of a parallel rule says so.
func TestAParallelRuleLeavesAMarkedCallToTheRouteTable(t *testing.T) {
	c := forked()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: 100, MaxPerSourcePerSec: 10, TrustedFrom: "trunks_and_allowed"}
	inOrder(t, routeBody(t, mustRender(t, c), "DISPATCH"), "$var(mayfork) = 1;\n\tif (isflagset(4)) {\n\t\t$var(mayfork) = 0;\n\t}\n\troute(RULES);")
	body := routeBody(t, mustRender(t, c), "RULES")
	inOrder(t, body, "# routing rule n11\n\tif ($var(found) == 0 && $var(sos) == 0 && $var(mayfork) == 1 &&")
	// a serial rule is as it was
	if strings.Contains(body, "# routing rule from-carrier\n\tif ($var(found) == 0 && $var(sos) == 0 && $var(mayfork)") {
		t.Error("a serial rule is given the test of a parallel one")
	}
	// without the emergency class there is no such flag
	if strings.Contains(routeBody(t, mustRender(t, forked()), "DISPATCH"), "isflagset(4)") {
		t.Error("isflagset(4) without the emergency class")
	}
}

// The record of a call sent to several trunks at once says "parallel" for the addresses after the first, and a call that is not forked is as it was.
func TestTheRecordOfAForkSaysParallel(t *testing.T) {
	c := forked()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: 100, MaxPerSourcePerSec: 10, TrustedFrom: "trunks_and_allowed"}
	c.TLSContexts = []config.TLSContext{{Name: "logs", CAFile: "/etc/osbc/tls/logs-ca.pem", CertificateFile: "/etc/osbc/tls/logs.crt", PrivateKeyFile: "/etc/osbc/tls/logs.key"}}
	c.I3Logging = &config.I3Logging{ElementID: "sbc.example.org", AgencyID: "county.example.org", TLSContext: "logs",
		Servers: []config.I3LogServer{{URL: "https://log1.example.com/i3"}, {URL: "https://log2.example.com/i3"}}}
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	if fork := block(t, f["routes.cfg"], "route[FORK_BRANCHES] {"); !strings.Contains(fork, "$sht(i3done=>\"f|\" + $dlg_var(i3tok)) = 1;") {
		t.Errorf("the fork does not mark its record in\n%s", fork)
	}
	if !strings.Contains(f["kamailio.cfg"], "$var(i3nx) = \"parallel\";") {
		t.Error("the record has no word for a fork")
	}
	if strings.Contains(block(t, mustRender(t, forked())["routes.cfg"], "route[FORK_BRANCHES] {"), "i3done") {
		t.Error("a fork marks a record that is not kept")
	}
}

// A branch that answers after the call was answered is looked at only if it comes from a trunk the fork names, for the call's own INVITE, once for each tag.
func TestALateAnswerOfAForkIsCheckedBeforeItIsAnswered(t *testing.T) {
	f := mustRender(t, forked())
	cfg := f["kamailio.cfg"]
	late := block(t, cfg, "route[LATE_REPLY] {")
	inOrder(t, late, "route(FORK_SRC);", "forkbye=>", "route(FORK_LOSER);")
	if !strings.Contains(late, "$(var(fkw){s.select,1,|}) == $cs") {
		t.Error("the late answer is not held to the call's INVITE number")
	}
	src := block(t, f["routes.cfg"], "route[FORK_SRC] {")
	if !strings.Contains(src, "$var(fksrc) = 1;") {
		t.Errorf("no source test in\n%s", src)
	}
	if !strings.Contains(block(t, cfg, "route[FORK_ELECT] {"), "$(var(fkci){s.md5})") {
		t.Error("the winner is kept under the reply's own Call-ID")
	}
	if loser := block(t, cfg, "route[FORK_LOSER] {"); strings.Contains(loser, `"1 ACK`) || strings.Contains(loser, `"2 BYE`) {
		t.Error("the numbers of the ACK and the BYE are fixed")
	}
}
