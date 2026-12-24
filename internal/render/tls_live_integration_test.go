// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// listenerConfig adds a TLS listener that demands a client certificate signed by the test root.
func listenerConfig(verify string) func(*config.Config) {
	return func(c *config.Config) {
		c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
		c.TLSContexts = []config.TLSContext{{
			Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key",
			CAFile: "/etc/osbc/tls/ca.pem", VerifyClient: verify,
		}}
	}
}

func TestTheTLSListenerEnforcesMutualTLSAndTheProtocolFloor(t *testing.T) {
	s := startSBCPrepared(t, listenerConfig("required"), nil, func(dir, ip string) { writeTestPKI(t, dir, ip) })
	got := s.probe("tls-listener")
	for _, want := range []string{"valid=accepted", "nocert=refused", "rogue=refused", "tls11=refused", "tls12only=accepted(v303)"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// With client verification off the same listener lets a client without a certificate in (and still refuses TLS 1.1):
// the strict result above comes from the policy, not from something else refusing everyone.
func TestTheTLSListenerWithoutClientVerificationAcceptsAClientWithoutACertificate(t *testing.T) {
	s := startSBCPrepared(t, listenerConfig("off"), nil, func(dir, ip string) { writeTestPKI(t, dir, ip) })
	got := s.probe("tls-listener")
	for _, want := range []string{"valid=accepted", "nocert=accepted", "tls11=refused"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// trunkConfig routes calls to a TLS trunk (the probe plays it), verified against the test root. A TLS trunk needs
// the TLS listener: Kamailio opens the outgoing connection from that socket.
func trunkConfig(serverName string) func(*config.Config) {
	return func(c *config.Config) {
		c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
		c.TLSContexts = []config.TLSContext{
			{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key", CAFile: "/etc/osbc/tls/ca.pem", VerifyClient: "required"},
			{Name: "carrier", CAFile: "/etc/osbc/tls/ca.pem", CertificateFile: "/etc/osbc/tls/sbc-client.crt", PrivateKeyFile: "/etc/osbc/tls/sbc-client.key"},
		}
		c.Trunks = []config.Trunk{{Name: "pbx", Host: c.Listen.Address, Port: 5071, Transport: "tls", TLSContext: "carrier", TLSServerName: serverName}}
		c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "pbx"}}
	}
}

func prepPKI(t *testing.T) func(dir, ip string) {
	return func(dir, ip string) { writeTestPKI(t, dir, ip) }
}

// A TLS trunk that was away gets every call from the first good probe on: the probes that were sent while it was away end only now, 30 s after they were sent, and
// say nothing about it. (After a failover each TLS trunk is one that was away: the standby's probes leave from an address it does not hold.)
func TestATLSTrunkThatIsBackIsNotLostToAnOldProbe(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig("pbx.test"), nil, prepPKI(t))
	time.Sleep(24 * time.Second)
	if got := s.probe("tls-back"); got != "finals=map[486:34]" {
		t.Error(got)
	}
}

func TestACallReachesATLSTrunkWithTheSBCsCertificateAndTheConfiguredName(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig("pbx.test"), nil, prepPKI(t))
	got := s.probe("tls-trunk")
	for _, want := range []string{"connection=ok", "invite=true", "sni=pbx.test", "client_cn=osbc-sbc"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// An IP address is not a server name: with none configured for an IP trunk, no SNI is sent (the profile's label name
// must not leak out as one).
func TestNoSNIIsSentToATLSTrunkNamedByAnIPAddress(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig(""), nil, prepPKI(t))
	got := s.probe("tls-trunk")
	if !strings.Contains(got, "invite=true") || !strings.Contains(got, "sni= ") {
		t.Errorf("want a connection with an empty SNI, got %q", got)
	}
}

func TestACallIsNotSentToATLSTrunkWhoseCertificateTheSBCDoesNotTrust(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig("pbx.test"), nil, prepPKI(t))
	got := s.probe("tls-trunk-untrusted")
	if !strings.Contains(got, "connection=failed") && !strings.Contains(got, "connection=none") {
		t.Errorf("the SBC completed a TLS connection to a trunk with an untrusted certificate: %q", got)
	}
	if strings.Contains(got, "invite=true") || strings.Contains(got, "caller=SIP/2.0_200") {
		t.Errorf("a call went through to an untrusted trunk: %q", got)
	}
}

// The trunk's certificate (made for pbx.test) is accepted by the CA check but names someone else than the name the SBC
// is configured to expect: a certificate from the right authority for the wrong server must not be trusted.
//
// Kamailio 6.1.5 verifies only the chain, so the name is read by the script's pre-flight (docs/CONFIG.md, TLS): a trunk whose
// certificate names another server is never sent the INVITE, and the caller is refused.
func TestACallIsNotSentToATLSTrunkWhoseCertificateNamesAnotherServer(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig("other.test"), nil, prepPKI(t))
	got := s.probe("tls-trunk")
	if strings.Contains(got, "invite=true") || !strings.Contains(got, "caller=SIP/2.0_503") {
		t.Errorf("a call went through to a trunk whose certificate is for another name, or the caller was not refused: %q", got)
	}
	// the refusal is counted, readable with kamcmd (an operator watching for a trunk that stopped being callable)
	if out := s.kamcmd("htable.get", "stats", "tls_gate_refused"); !strings.Contains(out, "value: 1") {
		t.Errorf("the refusal was not counted: %q", out)
	}
	// and the helper that publishes the counters reads the signalling service's own output
	if got, err := sigstatus.ParseDump([]byte(s.kamcmd("htable.dump", "stats"))); err != nil || got["tls_gate_refused"] != 1 {
		t.Errorf("the published counters: %v %v", got, err)
	}
}

// The floor comes from the configuration, not from the operating system's crypto policy (which already refuses
// TLS 1.1): with min_version 1.3 a client limited to TLS 1.2 is refused and a TLS 1.3 client is let in.
func TestTheMinimumVersionInTheConfigurationIsEnforced(t *testing.T) {
	cfg := func(c *config.Config) {
		listenerConfig("off")(c)
		c.TLSContexts[0].MinVersion = "1.3"
		c.TLSContexts[0].CAFile = ""
	}
	s := startSBCPrepared(t, cfg, nil, prepPKI(t))
	got := s.probe("tls-listener")
	for _, want := range []string{"valid=accepted(v304)", "tls12only=refused"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// A client that connects to the TLS listener and never handshakes is held by the per-source connection limit like any
// other TCP client: the handshake-only flood cannot fill the connection table from one address.
func TestAnIdleTLSClientIsLimitedPerSourceAddress(t *testing.T) {
	cfg := func(c *config.Config) {
		listenerConfig("required")(c)
		c.Security.Limits.TCPPerSource = 5
	}
	s := startSBCPrepared(t, cfg, nil, prepPKI(t))
	got := s.probe("tls-conn-limit")
	var attempted, open int
	if _, err := fmt.Sscanf(got, "attempted=%d open=%d", &attempted, &open); err != nil || attempted < 15 {
		t.Fatalf("probe did not run: %q", got)
	}
	if open > 6 {
		t.Errorf("%d of %d idle connections from one address are still held with a limit of 5: %q", open, attempted, got)
	}
	if open == 0 {
		t.Errorf("no connection was held at all, so the count proves nothing: %q", got)
	}
}

// Proves the test above can fail: with a limit far above the number of attempts every idle connection stays open.
func TestTheIdleConnectionProbeSeesAMissingLimit(t *testing.T) {
	cfg := func(c *config.Config) {
		listenerConfig("required")(c)
		c.Security.Limits.TCPPerSource = 1000
	}
	got := startSBCPrepared(t, cfg, nil, prepPKI(t)).probe("tls-conn-limit")
	var attempted, open int
	if _, err := fmt.Sscanf(got, "attempted=%d open=%d", &attempted, &open); err != nil || open < 15 {
		t.Fatalf("with no effective limit the probe should see nearly all connections open, got %q", got)
	}
}

// mediaConfig is trunkConfig with a media_security value.
func mediaConfig(ms string) func(*config.Config) {
	return func(c *config.Config) {
		trunkConfig("pbx.test")(c)
		c.Trunks[0].MediaSecurity = ms
	}
}

func media(t *testing.T, ms, caller, answer, reinvite string) string {
	t.Helper()
	s := startSBCPrepared(t, mediaConfig(ms), nil, prepPKI(t))
	return s.probe("tls-media:" + caller + ":" + answer + ":" + reinvite)
}

func mustContain(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// required: a plain caller is offered exactly one SDES suite, SRTP only, no DTLS; the caller gets plain RTP back.
func TestRequiredMediaSecurityEncryptsAPlainCallTowardTheTrunkWithSDES(t *testing.T) {
	got := media(t, "required", "rtp", "srtp", "-")
	mustContain(t, got, "trunk_proto=RTP_SAVP", "trunk_suites=AES_CM_128_HMAC_SHA1_80 ", "trunk_fingerprint=false",
		"caller_status=SIP/2.0_200_OK", "caller_proto=RTP_AVP", "caller_suites= ")
}

// required is not a preference: an answer that is not SRTP with the offered suite gets the caller no media at all (nothing is
// anchored in the clear), whatever way it falls short.
func TestRequiredMediaSecurityRefusesAnAnswerThatIsNotSRTP(t *testing.T) {
	for _, answer := range []string{
		"rtp",         // plain RTP
		"unencrypted", // SAVP, but the session parameters switch the protection off
		"nocrypto",    // SAVP with no key at all
		"suite32",     // a suite that was not offered (32-bit tag)
		"decoy",       // a rejected SRTP stream in front of a plain stream
		"spaced",      // a plain stream written with extra spacing, with a decoy attribute line
	} {
		got := media(t, "required", "rtp", answer, "-")
		if !strings.Contains(got, "caller_proto= ") {
			t.Errorf("answer %q: the caller was given media: %q", answer, got)
		}
	}
}

// SDES keys offered by a caller over UDP are refused: they would cross the network in the clear. Nothing reaches the trunk.
func TestAnSRTPOfferOverUDPIsRefused(t *testing.T) {
	for _, ms := range []string{"off", "", "required"} {
		got := media(t, ms, "srtp", "rtp", "-")
		mustContain(t, got, "trunk=none", "caller_status=SIP/2.0_488")
	}
}

// Over TLS the keys are protected: an SRTP caller is decrypted toward a plain trunk, and the call is answered with SRTP.
func TestOffMediaSecurityDecryptsAnSRTPCallerOverTLSTowardTheTrunk(t *testing.T) {
	cfg := func(c *config.Config) {
		listenerConfig("optional")(c)
		c.Classification = []config.ClassificationRule{{Name: "esrp", Action: config.ClassAllow, TLSPeerName: "esrp.test"}}
	}
	s := startSBCPrepared(t, cfg, nil, prepPKI(t))
	got := s.probe("tls-invite-peer@srtp")
	mustContain(t, got, "trunk=INVITE", "trunk_proto=RTP_AVP") // the trunk is on UDP: it is given plain RTP, never keys of the relay's own
	if strings.Contains(got, "488") {
		t.Errorf("an SRTP offer over TLS was refused: %q", got)
	}
	if plain := s.probe("tls-invite-peer"); !strings.Contains(plain, "trunk=INVITE") {
		t.Errorf("a plain offer over TLS was not routed: %q", plain)
	}
}

// Left out, media_security changes nothing: a plain offer reaches the trunk as plain.
func TestUnsetMediaSecurityLeavesThePlainOfferAlone(t *testing.T) {
	got := media(t, "", "rtp", "rtp", "-")
	mustContain(t, got, "trunk_proto=RTP_AVP", "trunk_suites= ", "caller_status=SIP/2.0_200_OK", "caller_proto=RTP_AVP")
}

// The trunk's own re-INVITE (a session refresh, a hold) is the trunk's offer: SRTP passes to the caller...
func TestRequiredMediaSecurityLetsTheTrunkRefreshTheSessionWithSRTP(t *testing.T) {
	got := media(t, "required", "rtp", "srtp", "srtp")
	mustContain(t, got, "reinvite_relayed_to_caller=true")
}

// ...and a plain one would drop the trunk leg to plain RTP behind the SBC's back: refused.
func TestRequiredMediaSecurityRefusesATrunkReINVITEThatDropsToPlainRTP(t *testing.T) {
	got := media(t, "required", "rtp", "srtp", "rtp")
	mustContain(t, got, "reinvite_relayed_to_caller=false", "reinvite_response=SIP/2.0_488")
}

// Proves the answer tests above can fail: without the check on the answer the plain answers are accepted and the caller is given media.
func TestTheRequiredSRTPProbeSeesAMissingAnswerCheck(t *testing.T) {
	s := startSBCPrepared(t, mediaConfig("required"), func(f Files) {
		weaken(t, f, `if ($var(egress) == 0 && $ft == $dlg(from_tag) && $dlg_var(msflags) =~ "transport-protocol=RTP/SAVP") {`, `if (false) {`)
	}, prepPKI(t))
	got := s.probe("tls-media:rtp:rtp:-")
	if strings.Contains(got, "caller_proto= ") {
		t.Errorf("with the check removed the probe should see the caller given media, got %q", got)
	}
}

// Proves the re-INVITE test can fail: without the check on the trunk's own offer, the plain re-INVITE is relayed.
func TestTheRequiredSRTPProbeSeesAMissingTrunkOfferCheck(t *testing.T) {
	s := startSBCPrepared(t, mediaConfig("required"), func(f Files) {
		weaken(t, f, `if ($var(egress) == 0 && has_totag() && $ft != $dlg(from_tag) && $dlg_var(msflags) =~ "transport-protocol=RTP/SAVP") {`, `if (false) {`)
	}, prepPKI(t))
	got := s.probe("tls-media:rtp:srtp:rtp")
	if strings.Contains(got, "reinvite_relayed_to_caller=false") {
		t.Errorf("with the check removed the plain re-INVITE should reach the caller, got %q", got)
	}
}

// A wildcard certificate names the trunk when it replaces the trunk's first label, and only that label.
func TestAWildcardCertificateNamesATrunkOfThatDomain(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig("a.pbx.test"), nil, prepPKI(t))
	got := s.probe("tls-trunk-wild")
	if !strings.Contains(got, "invite=true") {
		t.Errorf("a call did not reach a trunk whose wildcard certificate covers it: %q", got)
	}
}

func TestAWildcardCertificateDoesNotCoverADeeperName(t *testing.T) {
	s := startSBCPrepared(t, trunkConfig("a.b.pbx.test"), nil, prepPKI(t))
	got := s.probe("tls-trunk-wild")
	if strings.Contains(got, "invite=true") || !strings.Contains(got, "caller=SIP/2.0_503") {
		t.Errorf("a wildcard certificate for *.pbx.test was taken for a.b.pbx.test: %q", got)
	}
}

// The refusal comes from the gate and nothing else: with the gate cut out of the route, the same call reaches the
// trunk whose certificate names another server.
func TestTheGateIsWhatKeepsACallFromAWrongNamedTrunk(t *testing.T) {
	cut := func(f Files) {
		f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], "$sht(tlsok=>pbx) == $null", "$var(trunkid) == \"never\"")
	}
	s := startSBCPrepared(t, trunkConfig("other.test"), cut, prepPKI(t))
	got := s.probe("tls-trunk")
	if !strings.Contains(got, "invite=true") {
		t.Errorf("without the gate the call should reach the wrong-named trunk, so the test proves nothing: %q", got)
	}
}

// A trunk that answers the pre-flight with a certificate for the right name but is first refused (wrong name) is called again
// once it presents the right one: the gate is not a one-way latch. (Covered by the probe loop: a trunk that does not pass is
// probed again every few seconds.)

// The answer is checked too, not only the call's start: if the gate lets a call through (here it is cut out) to a trunk
// whose connection does not carry a certificate naming it, the trunk's answer is not relayed with its media.
func wrongNamedTrunkAnswer(t *testing.T, post func(Files)) string {
	t.Helper()
	return wrongNamedTrunkScenario(t, "tls-media:rtp:rtp:-", post)
}

func wrongNamedTrunkScenario(t *testing.T, scenario string, post func(Files)) string {
	t.Helper()
	cfg := func(c *config.Config) {
		trunkConfig("other.test")(c)
		c.Trunks[0].MediaSecurity = ""
	}
	cut := func(f Files) {
		f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], "$sht(tlsok=>pbx) == $null", "$var(trunkid) == \"never\"")
		if post != nil {
			post(f)
		}
	}
	return startSBCPrepared(t, cfg, cut, prepPKI(t)).probe(scenario)
}

func TestTheAnswerOfATrunkWhoseCertificateNamesAnotherServerCarriesNoMedia(t *testing.T) {
	got := wrongNamedTrunkAnswer(t, nil)
	if !strings.Contains(got, "trunk_proto=") || strings.Contains(got, "caller_proto=RTP_AVP") {
		t.Errorf("the trunk's media reached the caller: %q", got)
	}
}

func TestTheAnswerNameProbeSeesAMissingReplyCheck(t *testing.T) {
	got := wrongNamedTrunkAnswer(t, func(f Files) {
		f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], "route(TLSREPLY);", "")
	})
	if !strings.Contains(got, "caller_proto=RTP_AVP") {
		t.Errorf("without the reply check the trunk's media should reach the caller, so the test proves nothing: %q", got)
	}
}

// A refused answer must not leave a media-less call standing: once the caller acknowledges the 2xx, the SBC ends the call on both sides.
func TestARefusedAnswerEndsTheCallOnBothSides(t *testing.T) {
	t.Run("certificate does not name the trunk", func(t *testing.T) {
		got := wrongNamedTrunkScenario(t, "tls-media:rtp:rtp:-:end", nil)
		mustContain(t, got, "bye_to_caller=true", "bye_to_trunk=true")
	})
	t.Run("media security required and the answer is plain RTP", func(t *testing.T) {
		s := startSBCPrepared(t, mediaConfig("required"), nil, prepPKI(t))
		mustContain(t, s.probe("tls-media:rtp:rtp:-:end"), "bye_to_caller=true", "bye_to_trunk=true")
	})
	t.Run("a late-offer call, whose ACK carries the answer", func(t *testing.T) {
		s := startSBCPrepared(t, mediaConfig("required"), nil, prepPKI(t))
		mustContain(t, s.probe("tls-media:none:rtp:-:end"), "bye_to_caller=true", "bye_to_trunk=true")
	})
	t.Run("an accepted answer is left alone", func(t *testing.T) {
		s := startSBCPrepared(t, mediaConfig("required"), nil, prepPKI(t))
		mustContain(t, s.probe("tls-media:rtp:srtp:-:end"), "bye_to_caller=false", "bye_to_trunk=false")
	})
}

// Requests inside a call reach the TLS trunk over a connection set up with the trunk's own client profile: the caller's BYE is relayed.
func TestTheCallersByeReachesATLSTrunk(t *testing.T) {
	s := startSBCPrepared(t, mediaConfig("required"), nil, prepPKI(t))
	mustContain(t, s.probe("tls-media:rtp:srtp:-:bye"), "bye_to_trunk=true")
}

// tlsAltConfig is the TLS trunk reached at two addresses: the SBC's own host at 5071 and 5072 (two stubs of the probe), with the server
// name every address's certificate must name.
func tlsAltConfig(serverName string) func(*config.Config) {
	return func(c *config.Config) {
		trunkConfig(serverName)(c)
		c.Trunks[0].Alternates = []config.Alternate{{Host: c.Listen.Address, Port: 5072}}
	}
}

// Each address of a TLS trunk has its own certificate check: the primary's certificate names another server, so the call goes to the
// alternate alone; once the primary shows the right certificate it is called first, and its 503 hands the call to the alternate.
func TestEachAddressOfATLSTrunkIsCheckedByItsOwnCertificate(t *testing.T) {
	s := startSBCPrepared(t, tlsAltConfig("pbx.test"), nil, prepPKI(t))
	got := s.probe("tls-alt")
	for _, want := range []string{"c1=alt ", "caller1=SIP/2.0_500", "c2=pri>alt ", "caller2=SIP/2.0_500", "c3=pri>alt ", "caller3=SIP/2.0_500"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// With no address showing a certificate that names the trunk nobody is called and the caller is refused.
func TestNoCallGoesToATLSTrunkWhenNoAddressNamesIt(t *testing.T) {
	s := startSBCPrepared(t, tlsAltConfig("other.test"), nil, prepPKI(t))
	got := s.probe("tls-alt-none")
	if !strings.Contains(got, "c1=nobody") || !strings.Contains(got, "caller1=SIP/2.0_503") {
		t.Errorf("a call was sent to a trunk none of whose addresses names it, or the caller was not refused: %q", got)
	}
}

func TestARenderedTLSConfigurationWithAlternatesPassesKamailioCheck(t *testing.T) {
	out := checkWithKamailio(t, mustRender(t, tlsAlternates()))
	if !strings.Contains(out, "config file ok") {
		t.Fatalf("unexpected kamailio output:\n%s", out)
	}
}

// The gate on the address chosen is a second line of defence behind the dispatcher's state: with the state of an address whose
// certificate does not name the trunk forced to "up", the call is still not sent there (it goes to the next address that has a verified
// certificate); with the check gone too, it would be sent to the wrong one.
func TestTheGateOnTheAddressChosenStopsACallTheDispatcherWouldSend(t *testing.T) {
	forceUp := func(f Files) {
		// the state a probe's failed check sets (not the one the call path sets for an address with no entry)
		const failed = "\t\t\t$sht(tlsok=>$var(tk)) = $null;\n\t\t\t$var(dsst) = \"i\";\n"
		if !strings.Contains(f["routes.cfg"], failed) {
			t.Fatal("the state set for a failed check is not in the template; update this test")
		}
		f["routes.cfg"] = strings.Replace(f["routes.cfg"], failed, strings.Replace(failed, `"i"`, `"a"`, 1), 1)
	}
	s := startSBCPrepared(t, tlsAltConfig("pbx.test"), forceUp, prepPKI(t))
	// the primary is chosen first, has no entry, is put out of service and the call goes to the alternate: nothing is sent to the primary
	if got := s.probe("tls-alt"); !strings.Contains(got, "c1=alt ") {
		t.Errorf("with the dispatcher wrong, the call went to the address whose certificate names another server: %q", got)
	}

	noGate := func(f Files) {
		forceUp(f)
		const gate = "if ($sht(tlsok=>$var(tlskey)) != $null) {"
		if !strings.Contains(f["routes.cfg"], gate) {
			t.Fatal("the gate is not in the template; update this test")
		}
		f["routes.cfg"] = strings.Replace(f["routes.cfg"], gate, "if (true) {", 1)
	}
	s2 := startSBCPrepared(t, tlsAltConfig("pbx.test"), noGate, prepPKI(t))
	if got := s2.probe("tls-alt"); !strings.Contains(got, "c1=pri") {
		t.Errorf("the probe did not see the call go to the address with the wrong certificate once the gate was gone: %q", got)
	}
}

// optional: SRTP is offered, and the trunk may answer with SRTP or with plain RTP; anything in between (SRTP switched off, no key, another suite) is refused.
func TestOptionalMediaSecurityAcceptsSRTPOrPlainAnswers(t *testing.T) {
	mustContain(t, media(t, "optional", "rtp", "srtp", "-"), "trunk_proto=RTP_SAVP", "caller_status=SIP/2.0_200_OK", "caller_proto=RTP_AVP")
	mustContain(t, media(t, "optional", "rtp", "rtp", "-"), "trunk_proto=RTP_SAVP", "caller_status=SIP/2.0_200_OK", "caller_proto=RTP_AVP")
	for _, answer := range []string{"unencrypted", "nocrypto", "suite32"} {
		if got := media(t, "optional", "rtp", answer, "-"); !strings.Contains(got, "caller_proto= ") {
			t.Errorf("answer %q: got %q", answer, got)
		}
	}
}

// optional lets the trunk's own re-INVITE be plain or SRTP.
func TestOptionalMediaSecurityLetsATrunkReInviteBePlain(t *testing.T) {
	mustContain(t, media(t, "optional", "rtp", "srtp", "rtp"), "reinvite_relayed_to_caller=true")
}

// optional is not a hole: a trunk's own re-INVITE that is SRTP only half-way is refused as it is under required.
func TestOptionalMediaSecurityRefusesAHalfWayTrunkReInvite(t *testing.T) {
	for _, kind := range []string{"nocrypto", "unencrypted", "suite32"} {
		if got := media(t, "optional", "rtp", "srtp", kind); !strings.Contains(got, "reinvite_relayed_to_caller=false") {
			t.Errorf("re-INVITE %q: got %q", kind, got)
		}
	}
}

// An answer whose only stream is rejected leaves a call with no audio: refused under both modes.
func TestAnAnswerWithNoActiveStreamIsRefused(t *testing.T) {
	for _, ms := range []string{"required", "optional"} {
		if got := media(t, ms, "rtp", "dead", "-"); !strings.Contains(got, "caller_proto= ") {
			t.Errorf("%s: the caller was given media: %q", ms, got)
		}
	}
}

// A late-offer call (the trunk makes the offer) to an optional trunk that offers plain RTP: the caller's answer must not turn it into SRTP.
func TestOptionalMediaSecurityOnALateOfferThatTheTrunkMakesPlain(t *testing.T) {
	mustContain(t, media(t, "optional", "none", "rtp", "-"), "caller_status=SIP/2.0_200_OK", "caller_proto=RTP_AVP")
}

// A late-offer call from a UDP caller to an SRTP trunk: the trunk's offer reaches the caller as plain RTP (no keys of the relay's on a clear transport), the
// caller's plain answer is taken, and the call stands.
func TestALateOfferFromAClearCallerToAnSRTPTrunkIsAnsweredPlain(t *testing.T) {
	got := media(t, "required", "none", "srtp", "-")
	mustContain(t, got, "caller_status=SIP/2.0_200_OK", "caller_proto=RTP_AVP", "caller_suites= ")
	s := startSBCPrepared(t, mediaConfig("required"), nil, prepPKI(t))
	mustContain(t, s.probe("tls-media:none:srtp:-:bye"), "bye_to_trunk=true") // the caller's ACK was taken: the call stands and its BYE reaches the trunk
}
