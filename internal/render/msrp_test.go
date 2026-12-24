// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

func msrpRenderConfig() config.Config {
	c := emergencyConfig()
	c.MSRP = &config.MSRP{}
	c.Trunks[0].MSRP = true
	return c
}

func TestTheMSRPRelayNeedsTheNENAFeature(t *testing.T) {
	c := msrpRenderConfig()
	for name, e := range map[string]license.Entitlements{
		"free":   license.Free(),
		"others": licenseWith(license.FeatureHA, license.FeatureSIPREC, license.FeatureLoST),
	} {
		f, err := KamailioFor(c, e)
		if !errors.Is(err, ErrNotLicensed) || f != nil {
			t.Errorf("%s: files %d, err %v, want ErrNotLicensed and no files", name, len(f), err)
		}
	}
	// the emergency class has the same feature, so the refusal must be the relay's own: take the class out of the check by testing the message
	if _, err := KamailioFor(c, license.Free()); err == nil || (!strings.Contains(err.Error(), "MSRP relay") && !strings.Contains(err.Error(), "emergency class")) {
		t.Errorf("the refusal: %v", err)
	}
	c2 := c
	c2.Emergency = nil // not a valid configuration, but the gate is what is looked at: only the relay's own gate may refuse
	if _, err := KamailioFor(c2, license.Free()); err == nil || !strings.Contains(err.Error(), "MSRP relay") {
		t.Errorf("the relay's own gate: %v", err)
	}
	if _, err := KamailioFor(c, licenseWith(license.FeatureNENA)); err != nil {
		t.Fatalf("with the feature: %v", err)
	}
	if _, err := KamailioFor(c, license.Free()); err == nil || !strings.Contains(err.Error(), `"nena"`) {
		t.Errorf("the refusal does not name the feature: %v", err)
	}
}

func msrpFiles(t *testing.T, c config.Config) Files {
	t.Helper()
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The sidecar gets one document with the section's values and every service address of the SBC, which the sidecar parses as it is written.
func TestTheMSRPSidecarGetsItsOwnConfiguration(t *testing.T) {
	c := msrpRenderConfig()
	c.Listen.Addresses = []string{"2001:db8::10"}
	c.Trunks[1].Host = "198.51.100.30" // with both families a trunk is an address
	c.MSRP = &config.MSRP{Port: 2900, MaxSessions: 7, MaxMessageBytes: 4096, ContentTypes: []string{"text/plain"}}
	doc := msrpFiles(t, c)[MSRPConfigFile]
	sc, err := msrp.ParseServiceConfig(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("%v in %q", err, doc)
	}
	want := []string{c.Listen.Address + ":2900", "[2001:db8::10]:2900"}
	if !slices.Equal(sc.Listen, want) || sc.MaxSessions != 7 || sc.MaxMessageBytes != 4096 || !slices.Equal(sc.ContentTypes, []string{"text/plain"}) {
		t.Errorf("%+v, want listen %v", sc, want)
	}
}

func TestTheMSRPSidecarDefaultsAreWritten(t *testing.T) {
	sc, err := msrp.ParseServiceConfig(strings.NewReader(msrpFiles(t, msrpRenderConfig())[MSRPConfigFile]))
	if err != nil {
		t.Fatal(err)
	}
	if sc.Control != config.MSRPControl || sc.MaxSessions != config.DefaultMSRPSessions || sc.MaxMessageBytes != config.DefaultMSRPMessageBytes ||
		!slices.Equal(sc.ContentTypes, config.DefaultMSRPTypes) || !strings.HasSuffix(sc.Listen[0], ":2855") {
		t.Errorf("%+v", sc)
	}
}

func TestWithoutTheMSRPSectionThereIsNoSidecarConfiguration(t *testing.T) {
	if _, ok := msrpFiles(t, emergencyConfig())[MSRPConfigFile]; ok {
		t.Error("a configuration for the sidecar without the section")
	}
}

// The signalling side (docs/MSRP.md): the script hands an MSRP offer to the relay as it is and sends on what the relay wrote.

func TestTheScriptHasNoMSRPCodeWithoutTheSection(t *testing.T) {
	f := msrpFiles(t, emergencyConfig())
	for _, name := range []string{"kamailio.cfg", "routes.cfg"} {
		for _, bad := range []string{"8097", "MSRP_OFFER", "MSRP_ANSWER", "MSRP_END", "msrp_sid"} {
			if strings.Contains(f[name], bad) {
				t.Errorf("%s has %q without the msrp section", name, bad)
			}
		}
	}
}

func TestTheRelaysCallInterfaceIsReachedByTheScript(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	all := f["kamailio.cfg"] + f["routes.cfg"]
	for _, want := range []string{
		`loadmodule "http_client.so"`,
		`modparam("http_client", "query_maxdatasize", 4096)`,
		`http_client_query("http://127.0.0.1:8097/v1/calls"`,
		`/v1/calls/$var(msid)/answer"`,
		`/v1/calls/$var(msid)/end"`,
		"X-Reply-Format: hex",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q", want)
		}
	}
	// the module is shared with LoST: its settings are not the MSRP's alone
	if n := strings.Count(f["kamailio.cfg"], `loadmodule "http_client.so"`); n != 1 {
		t.Errorf("http_client loaded %d times", n)
	}
	l := msrpRenderConfig()
	l.LoST = &config.LoST{DefaultTrunk: "carrier-a"}
	if lf, err := KamailioFor(l, licenseWith(license.FeatureNENA, license.FeatureLoST)); err == nil {
		if n := strings.Count(lf["kamailio.cfg"], `loadmodule "http_client.so"`); n != 1 {
			t.Errorf("with LoST too, http_client loaded %d times", n)
		}
	}
}

func TestOnlyATrunkWithTheFlagTakesAnMSRPCall(t *testing.T) {
	c := msrpRenderConfig()
	f := msrpFiles(t, c)
	if d := dispatchBlock(t, f["routes.cfg"], "carrier-a"); !strings.Contains(d, `$var(msrpok) = 1;`) ||
		!strings.Contains(d, `$var(msrpallow) = "203.0.113.5";`) || !strings.Contains(d, `$var(msrptloc) = "`+c.Listen.Address+`";`) {
		t.Errorf("the trunk with the flag:\n%s", d)
	}
	if d := dispatchBlock(t, f["routes.cfg"], "psap"); strings.Contains(d, "msrpok") {
		t.Errorf("a trunk without the flag takes MSRP:\n%s", d)
	}
	// every call starts with the flag off: $var values outlive the message in a worker
	if init := dispatchInit(c); !strings.Contains(init, `$var(msrpok) = 0;`) {
		t.Errorf("dispatchInit: %q", init)
	}
}

func TestTheMSRPOfferIsHandedOverBeforeTheMediaRelayIsTouched(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	r := scriptRoute(t, f, "RELAY")
	offer, pre, manage := strings.Index(r, "route(MSRP_OFFER)"), strings.Index(r, "route(SDP_PRECHECK)"), strings.Index(r, `rtpengine_manage("$var(rtpflags)")`)
	if offer < 0 || pre < 0 || manage < 0 || offer > pre || offer > manage {
		t.Fatalf("offer %d, precheck %d, manage %d", offer, pre, manage)
	}
	// only the call's first INVITE, only a plain SDP, only a trunk that took the flag
	guard := r[strings.LastIndex(r[:offer], "if ("):offer]
	for _, want := range []string{`is_method("INVITE")`, `!has_totag()`, `$var(msrpok) == 1`, `has_body("application/sdp")`, `$var(multisdp) == 0`, `m=message`} {
		if !strings.Contains(guard, want) {
			t.Errorf("the guard of the offer lacks %q:\n%s", want, guard)
		}
	}
}

func TestTheRelayIsToldWhoIsCallingFromTheSocketAndNothingElse(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	o := scriptRoute(t, f, "MSRP_OFFER")
	for _, want := range []string{`X-Caller-Source: " + $si`, `X-Caller-Local: " + $Ri`, `X-Trunk-Allow: " + $var(msrpallow)`, `X-Trunk-Local: " + $var(msrptloc)`} {
		if !strings.Contains(o, want) {
			t.Errorf("the offer does not carry %q", want)
		}
	}
	// the caller's address is the one the packet came from: never a value of a header the caller wrote
	for _, bad := range []string{"$hdr(", "$ct", "$fu", "$ru", "$cs", "$ai", "$rb{"} {
		if strings.Contains(o, bad) {
			t.Errorf("the offer reads %s", bad)
		}
	}
}

func TestAnMSRPOfferTheRelayRefusesIsRefusedAndTheSlotFreed(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	o := scriptRoute(t, f, "MSRP_OFFER")
	for _, want := range []string{`sl_send_reply("488"`, `sl_send_reply("503"`, `$sht(calls=>$var(ckey)) = $null;`, "exit;", `$dlg_var(msrp) = "1";`, `$dlg_var(msrp_sid) = $var(msid);`} {
		if !strings.Contains(o, want) {
			t.Errorf("no %q in route[MSRP_OFFER]", want)
		}
	}
	// the dialog does not hold the call before the relay took it, and nothing but what the relay wrote is the body
	if strings.Index(o, `$dlg_var(msrp) = "1"`) < strings.Index(o, "set_body(") {
		t.Error("the dialog is marked before the body is replaced")
	}
}

func TestTheTrunksAnswerIsGivenToTheRelayAndNeverPassedOn(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	if r := scriptRoute(t, f, "MSRP_ANSWER"); !strings.Contains(r, `/answer"`) || !strings.Contains(r, "set_body(") || !strings.Contains(r, "$var(ok) = 0;") {
		t.Errorf("route[MSRP_ANSWER]:\n%s", r)
	}
	// in the reply route: before every check that would hand the trunk's body to the media relay
	rep := block(t, f["kamailio.cfg"]+f["routes.cfg"], "onreply_route[MEDIA_REPLY] {")
	a, m := strings.Index(rep, "route(MSRP_ANSWER)"), strings.Index(rep, `rtpengine_manage("$var(rf)")`)
	if a < 0 || m < 0 || a > m {
		t.Fatalf("answer %d, manage %d", a, m)
	}
	guard := rep[strings.LastIndex(rep[:a], "if ("):a]
	for _, want := range []string{`$dlg_var(msrp) == "1"`, `is_method("INVITE")`} {
		if !strings.Contains(guard, want) {
			t.Errorf("the guard of the answer lacks %q:\n%s", want, guard)
		}
	}
}

func TestAnMSRPDialogTakesNoOtherSDPAndEveryEndPathEndsTheCall(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	all := f["kamailio.cfg"] + f["routes.cfg"]
	r := scriptRoute(t, f, "RELAY")
	i := strings.Index(r, `$dlg_var(msrp) == "1" && $var(sdp) == 1`)
	if i < 0 {
		t.Fatal("an SDP in a dialog that is an MSRP call is not refused")
	}
	if !strings.Contains(r[i:i+400], `"488"`) {
		t.Errorf("not refused with 488:\n%s", r[i:i+400])
	}
	for _, where := range []string{"event_route[dialog:end] {", "failure_route[MEDIA_FAIL] {", "route[ENDCALL] {"} {
		if b := block(t, all, where); !strings.Contains(b, "route(MSRP_END)") {
			t.Errorf("%s does not end the relay's session", where)
		}
	}
	e := scriptRoute(t, f, "MSRP_END")
	for _, want := range []string{`/end"`, `$var(msid)`} {
		if !strings.Contains(e, want) {
			t.Errorf("route[MSRP_END] lacks %q", want)
		}
	}
}

func TestAnMSRPCallDoesNotMoveToAnotherTrunk(t *testing.T) {
	// the relay's session lets the first trunk's addresses connect: a call that goes elsewhere would be one nobody can carry
	c := msrpRenderConfig()
	c.Routes = nil
	c.Routing = []config.RoutingRule{{Name: "e911", Prefix: "911", To: []string{"carrier-a", "psap"}}}
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	fail := block(t, f["kamailio.cfg"]+f["routes.cfg"], "failure_route[MEDIA_FAIL] {")
	n := 0
	for _, l := range strings.Split(fail, "\n") {
		if strings.Contains(l, "$dlg_var(rn1) != $null") && strings.Contains(l, "is_method") {
			n++
			if !strings.Contains(l, `$dlg_var(msrp) != "1"`) {
				t.Errorf("a call of the routing list moves on whatever it is: %s", l)
			}
		}
	}
	if n == 0 {
		t.Fatal("the list's move is not in the failure route")
	}
}

// scriptRoute is a route of the script, wherever it is written.
func scriptRoute(t *testing.T, f Files, name string) string {
	t.Helper()
	return block(t, f["kamailio.cfg"]+f["routes.cfg"], "route["+name+"] {")
}

func TestThePreemptionGateDoesNotMoveAnMSRPCallAndEndsItsSessionWhenItRefuses(t *testing.T) {
	c := msrpRenderConfig()
	c.Trunks[0].MaxCalls, c.Trunks[0].Preemption = 3, true
	c.Routing = []config.RoutingRule{{Name: "e911", Prefix: "911", To: []string{"carrier-a", "psap"}}}
	c.Routes = nil
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA))
	if err != nil {
		t.Fatal(err)
	}
	g := scriptRoute(t, f, "PREEMPT_GATE")
	if !strings.Contains(g, `while ($dlg_var(rn1) != $null && $dlg_var(msrp) != "1")`) {
		t.Errorf("the gate moves an MSRP call:\n%s", g)
	}
	i := strings.Index(g, `sl_send_reply("503", "Emergency Call Failed")`)
	if i < 0 || !strings.Contains(g[:i], "route(MSRP_END)") {
		t.Errorf("the gate's refusal leaves the relay's session:\n%s", g)
	}
}

func TestTheOfferAndTheAnswerTakeNoBytesBeyondTheContentLength(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	r := scriptRoute(t, f, "RELAY")
	i := strings.Index(r, "route(MSRP_OFFER)")
	guard := r[strings.LastIndex(r[:i], "if ("):i]
	for _, want := range []string{`$cl == $(rb{s.len})`, `$(hdr(Content-Length)[1]) == $null`, `$(hdr(l)[1]) == $null`} {
		if !strings.Contains(guard, want) {
			t.Errorf("the offer's guard lacks %q", want)
		}
	}
	if a := scriptRoute(t, f, "MSRP_ANSWER"); !strings.Contains(a, `$cl == $(rb{s.len})`) {
		t.Error("the answer is posted whatever follows the Content-Length")
	}
}

func TestOnlyTheFirstInvitesAnswerGoesToTheRelayAndNoOtherDescriptionIsCarried(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	rep := block(t, f["kamailio.cfg"]+f["routes.cfg"], "onreply_route[MEDIA_REPLY] {")
	a := strings.Index(rep, "route(MSRP_ANSWER)")
	guard := rep[strings.LastIndex(rep[:a], "if ("):a]
	for _, want := range []string{`$cs == $dlg_var(init_cseq)`, `$T_req($ft) == $dlg(from_tag)`} {
		if !strings.Contains(guard, want) {
			t.Errorf("the answer's guard lacks %q", want)
		}
	}
	// a description in any other reply of the call is replaced, before the branch that gives it to the media relay
	other := strings.Index(rep[a:], `} else if ($dlg_var(msrp) == "1" && $var(sdp) == 1) {`)
	if other < 0 || a+other > strings.Index(rep, `rtpengine_manage("$var(rf)")`) {
		t.Error("another description in an MSRP call's reply is not replaced before the media relay's branch")
	}
}

func TestAnMSRPCallThatCannotBeSentEndsItsSession(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	r := scriptRoute(t, f, "RELAY")
	i := strings.Index(r, "sl_reply_error()")
	if i < 0 || !strings.Contains(r[strings.LastIndex(r[:i], "if ($var(sockok) != 1 || !t_relay())"):i], "route(MSRP_END)") {
		t.Error("a call that cannot be relayed leaves the relay's session")
	}
}

func TestTheRelaysWaitIsShortWithoutLoST(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	if !strings.Contains(f["kamailio.cfg"], `modparam("http_client", "connection_timeout", 750)`) {
		t.Error("a SIP worker waits for a relay that hangs as long as for LoST")
	}
}
