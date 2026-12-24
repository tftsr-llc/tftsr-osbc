// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// withTLS is base() with a TLS listener (mutual TLS) and a TLS trunk named by host name.
func withTLS() config.Config {
	c := base()
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
	c.TLSContexts = []config.TLSContext{
		{
			Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key",
			CAFile: "/etc/osbc/tls/clients-ca.pem", VerifyClient: "required",
		},
		{Name: "carrier", CAFile: "/etc/osbc/tls/carrier-ca.pem", CertificateFile: "/etc/osbc/tls/client.crt", PrivateKeyFile: "/etc/osbc/tls/client.key"},
	}
	c.Trunks[1] = config.Trunk{Name: "pbx", Host: "pbx.example.com", Port: 5071, Transport: "tls", TLSContext: "carrier"}
	return c
}

func TestWithoutTLSNothingTLSIsRendered(t *testing.T) {
	f := mustRender(t, base())
	if _, ok := f["tls.cfg"]; ok {
		t.Error("tls.cfg is produced for a configuration without TLS")
	}
	for _, s := range []string{"listen=tls:", "enable_tls", `"tls.so"`, "xavp(tls"} {
		if strings.Contains(f["kamailio.cfg"], s) || strings.Contains(f["routes.cfg"], s) {
			t.Errorf("%q appears without TLS", s)
		}
	}
}

func TestATLSListenerIsRendered(t *testing.T) {
	f := mustRender(t, withTLS())
	k := f["kamailio.cfg"]
	for _, want := range []string{
		"listen=tls:192.0.2.10:5061",
		"enable_tls=1",
		`loadmodule "tls.so"`,
		`modparam("tls", "config", "/etc/kamailio/tls.cfg")`,
		`modparam("tls", "xavp_cfg", "tls")`,
	} {
		if !strings.Contains(k, want) {
			t.Errorf("kamailio.cfg lacks %q", want)
		}
	}
}

func TestAnIPv6TLSListenerIsBracketed(t *testing.T) {
	c := baseV6()
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
	c.TLSContexts = []config.TLSContext{{Name: "server", CertificateFile: "/etc/osbc/tls/s.crt", PrivateKeyFile: "/etc/osbc/tls/s.key"}}
	f := mustRender(t, c)
	if !strings.Contains(f["kamailio.cfg"], "listen=tls:[2001:db8::10]:5061") {
		t.Error("the IPv6 TLS listener is not bracketed")
	}
	if !strings.Contains(f["tls.cfg"], "[server:[2001:db8::10]:5061]") {
		t.Errorf("the server profile is not keyed by the bracketed address:\n%s", f["tls.cfg"])
	}
}

func TestTheServerProfile(t *testing.T) {
	cfg := mustRender(t, withTLS())["tls.cfg"]
	section := between(cfg, "[server:192.0.2.10:5061]", "\n[")
	for _, want := range []string{
		"method = TLSv1.2+",
		"certificate = /etc/osbc/tls/server.crt",
		"private_key = /etc/osbc/tls/server.key",
		"ca_list = /etc/osbc/tls/clients-ca.pem",
		"verify_client = on",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("server profile lacks %q:\n%s", want, section)
		}
	}
}

func TestClientVerificationModes(t *testing.T) {
	for mode, want := range map[string]string{"": "verify_client = off", "off": "verify_client = off", "optional": "verify_client = optional", "required": "verify_client = on"} {
		c := withTLS()
		c.TLSContexts[0].VerifyClient = mode
		if mode == "" || mode == "off" {
			c.TLSContexts[0].CAFile = ""
		}
		section := between(mustRender(t, c)["tls.cfg"], "[server:192.0.2.10:5061]", "\n[")
		if !strings.Contains(section, want) {
			t.Errorf("verify_client %q: want %q in\n%s", mode, want, section)
		}
	}
}

func TestMinimumVersion13(t *testing.T) {
	c := withTLS()
	c.TLSContexts[0].MinVersion = "1.3"
	if !strings.Contains(mustRender(t, c)["tls.cfg"], "method = TLSv1.3+") {
		t.Error("min_version 1.3 did not render TLSv1.3+")
	}
}

func TestEveryProfileRefusesTheOldProtocols(t *testing.T) {
	cfg := mustRender(t, withTLS())["tls.cfg"]
	for _, bad := range []string{"SSLv", "TLSv1.0", "TLSv1.1", "TLSv1+", "TLSv1 ", "method = TLSv1\n", "verify_certificate = no", "require_certificate = no"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("tls.cfg contains %q", bad)
		}
	}
	// the profiles that apply when nothing more specific matches fail closed
	def := between(cfg, "[client:default]", "\n[")
	for _, want := range []string{"method = TLSv1.2+", "verify_certificate = yes", "require_certificate = yes"} {
		if !strings.Contains(def, want) {
			t.Errorf("[client:default] lacks %q:\n%s", want, def)
		}
	}
}

// Kamailio refuses to start unless its default server profile has a certificate that loads, so the fallback carries
// the listener's identity (and still demands a verified client).
func TestTheDefaultServerProfileHasAnIdentityAndStaysStrict(t *testing.T) {
	def := between(mustRender(t, withTLS())["tls.cfg"], "[server:default]", "\n[")
	for _, want := range []string{"certificate = /etc/osbc/tls/server.crt", "private_key = /etc/osbc/tls/server.key", "ca_list = /etc/osbc/tls/clients-ca.pem", "verify_client = on"} {
		if !strings.Contains(def, want) {
			t.Errorf("[server:default] lacks %q:\n%s", want, def)
		}
	}
}

func TestATLSTrunkGetsItsOwnClientProfile(t *testing.T) {
	cfg := mustRender(t, withTLS())["tls.cfg"]
	section := between(cfg, "[client:any]", "\n[")
	for _, want := range []string{
		"server_name = pbx.example.com",
		"method = TLSv1.2+",
		"verify_certificate = yes",
		"require_certificate = yes",
		"ca_list = /etc/osbc/tls/carrier-ca.pem",
		"certificate = /etc/osbc/tls/client.crt",
		"private_key = /etc/osbc/tls/client.key",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the trunk's client profile lacks %q:\n%s", want, section)
		}
	}
}

func TestATrunkContextWithoutIdentityPresentsNoCertificate(t *testing.T) {
	c := withTLS()
	c.TLSContexts[1].CertificateFile, c.TLSContexts[1].PrivateKeyFile = "", ""
	section := between(mustRender(t, c)["tls.cfg"], "[client:any]", "\n[")
	for _, line := range strings.Split(section, "\n") {
		if strings.HasPrefix(line, "private_key") || strings.HasPrefix(line, "certificate") {
			t.Errorf("an identity is rendered for a context that has none: %q", line)
		}
	}
}

func TestTheRouteSelectsTheTrunksClientProfileAndName(t *testing.T) {
	r := mustRender(t, withTLS())["routes.cfg"]
	for _, want := range []string{
		`$xavp(tls=>server_name) = "pbx.example.com";`,
		`transport=tls`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("routes.cfg lacks %q", want)
		}
	}
	if strings.Contains(r, "server_id") {
		t.Error("a trunk with a server name is selected by that name, not by an id")
	}
	// the profile is chosen before the destination is set, in the trunk's own route block
	if strings.Index(r, `$xavp(tls=>server_name)`) > strings.Index(r, `$du = "sip:" + $var(dnsa) + ":5071;transport=tls"`) {
		t.Error("the TLS profile is selected after the destination")
	}
}

func TestAServerNameOverridesTheHostAndAnIPAddressSendsNoSNI(t *testing.T) {
	c := withTLS()
	c.Trunks[1].TLSServerName = "sbc.carrier.example"
	if r := mustRender(t, c)["routes.cfg"]; !strings.Contains(r, `$xavp(tls=>server_name) = "sbc.carrier.example";`) {
		t.Error("tls_server_name is not used as the SNI")
	}
	c = withTLS()
	c.Trunks[1] = config.Trunk{Name: "pbx", Host: "203.0.113.9", Port: 5071, Transport: "tls", TLSContext: "carrier"}
	r := mustRender(t, c)["routes.cfg"]
	if strings.Contains(r, "server_name") {
		t.Error("an SNI is sent for an IP address (RFC 6066 forbids it)")
	}
	if !strings.Contains(r, `$xavp(tls=>server_id) = "pbx";`) {
		t.Error("an IP trunk's profile is not selected by id")
	}
}

func TestTLSIsDeterministic(t *testing.T) {
	a, b := mustRender(t, withTLS()), mustRender(t, withTLS())
	for n := range a {
		if a[n] != b[n] {
			t.Fatalf("%s differs between renders", n)
		}
	}
}

func TestOnlyPathsAreRendered(t *testing.T) {
	for n, content := range mustRender(t, withTLS()) {
		if strings.Contains(content, "BEGIN ") {
			t.Errorf("%s contains PEM text", n)
		}
	}
}

// between returns the text from start up to (not including) the next occurrence of end after it, or "" if start is absent.
func between(s, start, end string) string {
	i := strings.Index(s, start)
	if i < 0 {
		return ""
	}
	rest := s[i+len(start):]
	if j := strings.Index(rest, end); j >= 0 {
		return start + rest[:j]
	}
	return start + rest
}

// A trunk named by an IP address sends no SNI, so its profile is chosen by server_id and its server_name is only a label.
func TestAnIPTrunksProfileIsLabelledAndSelectedByID(t *testing.T) {
	c := withTLS()
	c.Trunks[1] = config.Trunk{Name: "pbx", Host: "203.0.113.9", Port: 5071, Transport: "tls", TLSContext: "carrier"}
	section := between(mustRender(t, c)["tls.cfg"], "[client:any]", "\n[")
	for _, want := range []string{"server_id = pbx", "server_name = pbx.trunk.invalid"} {
		if !strings.Contains(section, want) {
			t.Errorf("lacks %q:\n%s", want, section)
		}
	}
}

// Two trunks that send the same name share one profile: it is written once.
func TestTrunksSharingANameShareOneProfile(t *testing.T) {
	c := withTLS()
	c.Trunks = append(c.Trunks, config.Trunk{Name: "pbx2", Host: "pbx.example.com", Port: 5072, Transport: "tls", TLSContext: "carrier"})
	if n := strings.Count(mustRender(t, c)["tls.cfg"], "server_name = pbx.example.com"); n != 1 {
		t.Errorf("the profile for pbx.example.com is written %d times, want 1", n)
	}
}

// Validation refuses a configuration where two trunks would share a profile name but not a context; the renderer
// refuses it too, rather than write one profile and silently serve both trunks with it.
func TestTheRendererRefusesTwoTrunksSharingAProfileNameButNotAContext(t *testing.T) {
	c := withTLS()
	c.TLSContexts = append(c.TLSContexts, config.TLSContext{Name: "other", CAFile: "/etc/osbc/tls/other-ca.pem"})
	c.Trunks = append(c.Trunks, config.Trunk{Name: "pbx2", Host: "pbx.example.com", Port: 5072, Transport: "tls", TLSContext: "other"})
	if _, err := tlsConfig(c, Runtime{}); err == nil {
		t.Error("two contexts for one profile name were rendered")
	}
}

func TestTheTLSConnectionCapIsExplicit(t *testing.T) {
	k := mustRender(t, withTLS())["kamailio.cfg"]
	if !strings.Contains(k, "tls_max_connections=") {
		t.Error("tls_max_connections is left at Kamailio's default")
	}
	if strings.Contains(mustRender(t, base())["kamailio.cfg"], "tls_max_connections") {
		t.Error("a TLS setting appears without TLS")
	}
}

// media_security picks what the SBC offers the trunk. Unset leaves the media offer as the caller sent it (no flags added).
func TestMediaSecurityFlagsPerTrunk(t *testing.T) {
	c := withTLS()
	if r := mustRender(t, c)["routes.cfg"]; strings.Contains(r, "msflags = \"transport-protocol") {
		t.Error("flags are added to a trunk with no media_security")
	}
	c.Trunks[1].MediaSecurity = "required"
	r := mustRender(t, c)["routes.cfg"]
	for _, want := range []string{"transport-protocol=RTP/SAVP", "DTLS=off", "SDES-only-AES_CM_128_HMAC_SHA1_80"} {
		if !strings.Contains(r, want) {
			t.Errorf("srtp required: routes.cfg lacks %q", want)
		}
	}
	c.Trunks[1].MediaSecurity = "off"
	r = mustRender(t, c)["routes.cfg"]
	if !strings.Contains(r, "transport-protocol=RTP/AVP") {
		t.Error("srtp off: routes.cfg lacks transport-protocol=RTP/AVP")
	}
	// SDES=off and DTLS=off would apply to the whole call and strip the encryption of the caller's own leg
	if strings.Contains(r, "SDES=off") || strings.Contains(r, "DTLS=off") {
		t.Error("srtp off: flags that would also switch off the caller leg's SRTP")
	}
}

// The flags are set per trunk in its own route block, and only the fixed words of the two modes ever reach the relay's flag string.
func TestMediaSecurityFlagsAreFixedWords(t *testing.T) {
	c := withTLS()
	c.Trunks[1].MediaSecurity = "required"
	f := mustRender(t, c)
	if !strings.Contains(f["kamailio.cfg"], "$var(msflags)") || !strings.Contains(f["kamailio.cfg"], "$dlg_var(msflags)") {
		t.Error("the flags are not carried from the first INVITE into the dialog's later requests")
	}
}

// The trunk's answer must be SRTP when SRTP was required: checked before the media relay sees it.
func TestARequiredSRTPAnswerIsCheckedBeforeTheRelayProcessesIt(t *testing.T) {
	k := mustRender(t, withTLS())["kamailio.cfg"]
	reply := k[strings.Index(k, "onreply_route[MEDIA_REPLY] {"):]
	reply = reply[:strings.Index(reply, "\n}\n")]
	i := strings.Index(reply, "RTP/SAVP")
	j := strings.Index(reply, `rtpengine_manage("$var(rf)")`)
	if i < 0 || j < 0 || i > j {
		t.Errorf("the SRTP check on the answer (at %d) must come before rtpengine_manage (at %d)", i, j)
	}
}

// The certificate's name is checked by Kamailio's script, not by the TLS library, so a TLS trunk is only called while a
// recent probe to it has seen a verified certificate that names it.
func TestATLSTrunkIsGatedOnAVerifiedCertificateName(t *testing.T) {
	f := mustRender(t, withTLS())
	k, r := f["kamailio.cfg"], f["routes.cfg"]
	for _, want := range []string{`loadmodule "uac.so"`, `"tlsok=>`, `"tlsprobed=>`, `"tlsflight=>`} {
		if !strings.Contains(k, want) {
			t.Errorf("kamailio.cfg lacks %q", want)
		}
	}
	for _, want := range []string{"route[TLSPROBE]", "event_route[uac:reply]", `$sht(tlsok=>pbx) == $null`, `"503"`, "$tls_peer_verified"} {
		if !strings.Contains(r, want) {
			t.Errorf("routes.cfg lacks %q", want)
		}
	}
	// the end of a probe nobody answered, 30 s after it was sent, does not remove what a later one has seen
	inOrder(t, r, "event_route[uac:reply] {", "if ($uac_req(evtype) == 2 && $sht(tlsok=>$var(tn)) != $null) {", "return;", "$sht(tlsok=>$var(tn)) = $null;")
	// the gate sits inside the route's block, before the call is handed on
	block := between(r, `$var(trunkid) = "pbx"`, "\n\t\treturn;\n\t}\n")
	if !strings.Contains(block, `tlsok=>pbx`) {
		t.Errorf("the route to pbx does not test the gate: %q", block)
	}
}

func TestTheGateIsAbsentWithoutATLSTrunk(t *testing.T) {
	f := mustRender(t, base())
	for _, s := range []string{"uac.so", "tlsok", "TLSPROBE", "uac:reply"} {
		if strings.Contains(f["kamailio.cfg"], s) || strings.Contains(f["routes.cfg"], s) {
			t.Errorf("%q appears without a TLS trunk", s)
		}
	}
}

// The expected names come from the validated configuration: the trunk's name, and for a name with several labels the
// single-label wildcard a carrier's certificate may carry. An IP trunk is matched on the address.
func TestTheExpectedCertificateNames(t *testing.T) {
	r := mustRender(t, withTLS())["routes.cfg"]
	if !strings.Contains(r, `"pbx.example.com"`) || !strings.Contains(r, `"*.example.com"`) {
		t.Errorf("the expected name and its wildcard are not in the probe check")
	}
	c := withTLS()
	c.Trunks[1] = config.Trunk{Name: "pbx", Host: "192.0.2.10", Port: 5071, Transport: "tls", TLSContext: "carrier"}
	r = mustRender(t, c)["routes.cfg"]
	if !strings.Contains(r, `"192.0.2.10"`) || !strings.Contains(r, "tls_peer_san_ip") {
		t.Errorf("an IP trunk is not matched on the certificate's address")
	}
}

// A reply to a call that arrives over a connection whose certificate does not name the trunk ends the gate and the call.
func TestAnInviteReplyIsCheckedAgainstTheTrunksName(t *testing.T) {
	r := mustRender(t, withTLS())["routes.cfg"]
	if !strings.Contains(r, "route[TLSNAME]") || !strings.Contains(r, "route[TLSREPLY]") {
		t.Fatal("no certificate-name route is rendered")
	}
	k := mustRender(t, withTLS())["kamailio.cfg"]
	if !strings.Contains(k, "route(TLSREPLY)") {
		t.Errorf("the reply route does not check the certificate")
	}
}

func TestCertNamesFollowTheTrunk(t *testing.T) {
	for _, tc := range []struct {
		trunk config.Trunk
		names []string
		ip    bool
	}{
		{config.Trunk{Host: "pbx.example.com"}, []string{"pbx.example.com", "*.example.com"}, false},
		{config.Trunk{Host: "pbx.example.com", TLSServerName: "SIP.Carrier.NET"}, []string{"sip.carrier.net", "*.carrier.net"}, false},
		{config.Trunk{Host: "pbx.local"}, []string{"pbx.local"}, false}, // a wildcard over a single label is never written
		{config.Trunk{Host: "192.0.2.10"}, []string{"192.0.2.10"}, true},
		{config.Trunk{Host: "pbx.example.com", TLSServerName: "192.0.2.7"}, []string{"192.0.2.7"}, true},
		{config.Trunk{Host: "2001:DB8::1"}, []string{"2001:db8::1"}, true},
	} {
		tc.trunk.Transport = "tls"
		names, ip := certNames(tc.trunk)
		if strings.Join(names, ",") != strings.Join(tc.names, ",") || ip != tc.ip {
			t.Errorf("%+v: got %v ip=%v, want %v ip=%v", tc.trunk, names, ip, tc.names, tc.ip)
		}
	}
}

// A request inside a call (the caller's BYE, a BYE the dialog module sends) is sent with the call's trunk's client profile, like a new call.
func TestRequestsInsideACallUseTheTrunksClientProfile(t *testing.T) {
	f := mustRender(t, withTLS())
	body := f["kamailio.cfg"] + f["routes.cfg"]
	i := strings.Index(body, "route[TLSCTX] {")
	if i < 0 {
		t.Fatal("route[TLSCTX] is not rendered for a TLS trunk")
	}
	ctx := body[i:]
	if j := strings.Index(ctx, "\n}\n"); j > 0 {
		ctx = ctx[:j]
	}
	if !strings.Contains(ctx, `$dlg_var(trunk_id) == "pbx"`) || !strings.Contains(ctx, `$xavp(tls=>server_name) = "pbx.example.com"`) {
		t.Errorf("the profile is not chosen by the call's trunk:\n%s", ctx)
	}
	if strings.Count(body, "route(TLSCTX);") != 3 {
		t.Errorf("route(TLSCTX) must run before the relay of a caller's in-dialog request and before each dlg_bye:\n%s", body)
	}
	if strings.Contains(func() string { g := mustRender(t, base()); return g["kamailio.cfg"] + g["routes.cfg"] }(), "TLSCTX") {
		t.Error("TLSCTX is rendered without a TLS trunk")
	}
}

// A refused answer ends the call once the caller acknowledges it.
func TestARefusedAnswerEndsTheCallAtTheCallersACK(t *testing.T) {
	g := mustRender(t, base())
	body := g["kamailio.cfg"] + g["routes.cfg"]
	for _, want := range []string{`$dlg_var(endcall) = "1";`, `$dlg_var(endcall) == "1"`, `dlg_bye("all");`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}

// Only the caller's ACK of the call's first INVITE may end the call (the trunk's own re-INVITE can carry the same CSeq), and it
// does so before the ACK's body is screened, so a late-offer call's ACK (which carries the answer) cannot skip it.
func TestTheEndOfARefusedCallIsOnlyForTheCallersACKAndComesFirst(t *testing.T) {
	g := mustRender(t, base())
	body := g["kamailio.cfg"] + g["routes.cfg"]
	if !strings.Contains(body, `$cs == $dlg_var(init_cseq)) {`+"\n\t\t$dlg_var(endcall)") && !strings.Contains(body, `$ft == $dlg(from_tag) && $cs == $dlg_var(init_cseq)`) {
		t.Error("the flag is set without checking that the reply answers the caller's request")
	}
	i := strings.Index(body, "route[RELAY] {")
	j := strings.Index(body[i:], "route(HAS_SDP);")
	k := strings.Index(body[i:], "route(ENDCALL);")
	if i < 0 || j < 0 || k < 0 || k > j {
		t.Errorf("route(ENDCALL) must run before the body is screened (HAS_SDP at %d, ENDCALL at %d)", j, k)
	}
	if !strings.Contains(body, `route[ENDCALL] {`) || !strings.Contains(body, `rtpengine_delete();`) {
		t.Error("ENDCALL must release the media session before ending the call")
	}
}

// A call the gate refuses is counted (and one that carried an emergency marker is counted apart), so a trunk that became uncallable
// shows in the stats table instead of only in a log line.
func TestAGateRefusalIsCounted(t *testing.T) {
	f := mustRender(t, withTLS())
	block := between(f["routes.cfg"], `$var(trunkid) = "pbx"`, "\n\t\treturn;\n\t}\n")
	for _, want := range []string{`$var(sk) = "tls_gate_refused";`, `$var(sk) = "tls_gate_refused_emergency";`, "route(STAT_INC);", "isflagset(2)"} {
		if !strings.Contains(block, want) {
			t.Errorf("the gate lacks %q:\n%s", want, block)
		}
	}
	if !strings.Contains(f["kamailio.cfg"], `"stats=>size=`) {
		t.Error("the stats table is not defined for a configuration with a TLS trunk")
	}
}

// A context with revocation lists gets its crl line only where a good list is kept: a file Kamailio cannot read stops it, and a list that does not cover an
// authority refuses every peer of it, so a context with no list is not checked (and the management service says so with an alarm).
func TestACRLIsNamedOnlyForAContextWithAKeptList(t *testing.T) {
	c := withTLS()
	c.TLSContexts[1].CRLURLs = []string{"http://crl.example.net/ca.crl"}
	files, err := KamailioWith(c, license.Free(), Runtime{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(files["tls.cfg"], "crl =") {
		t.Errorf("a crl is named with nothing kept:\n%s", files["tls.cfg"])
	}
	files, err = KamailioWith(c, license.Free(), Runtime{CRLKept: map[string]bool{"carrier": true}})
	if err != nil {
		t.Fatal(err)
	}
	tls := files["tls.cfg"]
	if strings.Count(tls, "crl = /var/lib/osbc-crl/carrier.pem\n") != 1 {
		t.Fatalf("the trunk profile names its list once:\n%s", tls)
	}
	// only the trunk's client profile, not the listener's profile (another context), and not before its ca_list
	i := strings.Index(tls, "crl = ")
	if !strings.Contains(tls[:i], "[client:any]") {
		t.Errorf("wrong place:\n%s", tls)
	}
	// a context nobody configured lists for, or a name that is not a context, is never named
	files, _ = KamailioWith(c, license.Free(), Runtime{CRLKept: map[string]bool{"server": true, "../x": true}})
	if strings.Contains(files["tls.cfg"], "crl =") {
		t.Errorf("a list was named for a context without addresses:\n%s", files["tls.cfg"])
	}
}

// optional offers what required offers: the mode is not in the flags (which the relay reads and a codec name could imitate) but in a dialog variable.
func TestOptionalMediaSecurityOffersWhatRequiredOffersAndTheModeIsADialogVariable(t *testing.T) {
	if o, r := mediaFlags(config.Trunk{MediaSecurity: "optional"}, false), mediaFlags(config.Trunk{MediaSecurity: "required"}, false); o != r {
		t.Errorf("optional %q, required %q", o, r)
	}
	c := withTLS()
	c.Trunks[1].MediaSecurity = "optional"
	all := func(r Files) string { return r["routes.cfg"] + r["kamailio.cfg"] }
	if a := all(mustRender(t, c)); !strings.Contains(a, `$var(smode) = "optional";`) || !strings.Contains(a, `$dlg_var(smode) = $var(smode);`) {
		t.Error("the mode of an optional trunk is not kept in the dialog")
	}
	c.Trunks[1].MediaSecurity = "required"
	c.Trunks[1].AllowedCodecs = []string{"PCMU", "osbc-optional"} // a codec name is never a mode
	if a := all(mustRender(t, c)); strings.Contains(a, `$var(smode) = "optional";`) {
		t.Error("a required trunk renders as optional")
	}
}

// Every run of the SRTP check gets its mode set just before it, from the dialog: a variable left by the message a worker handled before is never read.
func TestEveryRunOfTheSRTPCheckSetsItsModeFirst(t *testing.T) {
	c := withTLS()
	c.Trunks[1].MediaSecurity = "optional"
	r := mustRender(t, c)
	a := r["routes.cfg"] + r["kamailio.cfg"]
	runs := strings.Count(a, `jsdt_run("osbc_srtp");`)
	if runs < 2 || strings.Count(a, `$var(secopt) = 0;
`) < runs || strings.Count(a, `if ($dlg_var(smode) == "optional") {`) < runs {
		t.Errorf("%d runs of the check, mode set %d times", runs, strings.Count(a, "$var(secopt) = 0;"))
	}
}

// A caller's SDES keys sit in its SDP: over UDP or TCP they would cross the network in the clear. The script refuses an SDP with a key line that
// comes from the caller's side on any transport but TLS, before the media relay is asked.
func TestTheScriptRefusesAKeyInTheCallersSDPOverAnUnencryptedTransport(t *testing.T) {
	r := mustRender(t, withTLS())
	a := r["routes.cfg"] + r["kamailio.cfg"]
	for _, want := range []string{
		`jsdt_run("osbc_keys");`,
		`$var(clearkeys) = 1;`,
		`$pr != "tls" && $pr != "wss"`,
		`SDP from $si refused: it carries media keys over a transport that is not encrypted`,
	} {
		if !strings.Contains(a, want) {
			t.Errorf("%q is not rendered", want)
		}
	}
	if !strings.Contains(strings.Join(mapValues(r), "\n"), "function osbc_keys()") {
		t.Error("the script has no key check")
	}
}

// The SBC never writes SDES keys toward a leg whose signalling is not encrypted: a trunk on UDP or TCP with media_security left out is offered plain RTP
// (what the relay would add on its own are keys of its own), and so is a caller that is not on TLS.
func TestNoKeysAreWrittenTowardAClearTransport(t *testing.T) {
	for _, tr := range []string{"udp", "tcp"} {
		if f := mediaFlags(config.Trunk{Transport: tr}, false); f != "transport-protocol=RTP/AVP" {
			t.Errorf("%s trunk with no media_security: %q", tr, f)
		}
	}
	if f := mediaFlags(config.Trunk{Transport: "tls"}, false); f != "" {
		t.Errorf("a TLS trunk with no media_security is left alone: %q", f)
	}
	r := mustRender(t, withTLS())
	a := r["routes.cfg"] + r["kamailio.cfg"]
	for _, want := range []string{
		`$dlg_var(cplain) = "1";`,
		`if ($dlg_var(cplain) == "1") {`,
		`$var(rf) = $var(rf) + " transport-protocol=RTP/AVP";`,
		`$var(ms) = $var(ms) + " transport-protocol=RTP/AVP";`,
	} {
		if !strings.Contains(a, want) {
			t.Errorf("%q is not rendered", want)
		}
	}
}

// The key check fails closed: the result starts as "keys found" and only the script's own finding of none clears it, so a run that does not happen refuses.
func TestTheKeyCheckFailsClosedAndReadsTheBytes(t *testing.T) {
	r := mustRender(t, withTLS())
	a := r["routes.cfg"] + r["kamailio.cfg"]
	if strings.Contains(a, `$var(clearkeys) = 0;`) || strings.Count(a, `$var(clearkeys) = 1;
`) < 2 {
		t.Error("the result of the key check is not preset to refuse")
	}
	js := strings.Join(mapValues(r), "\n")
	for _, want := range []string{`bodyBytes()`, `key-mgmt`, `k[ \t]*=`} {
		if !strings.Contains(js, want) {
			t.Errorf("%q is not in the key check", want)
		}
	}
	if i := strings.Index(js, "function osbc_keys()"); i < 0 || !strings.Contains(js[i:i+700], "bodyBytes()") {
		t.Error("the key check does not read the body as bytes")
	}
}

// A lab or a load test may need SRTP over a signalling that is not encrypted (the load generator measures SRTP calls over UDP). security.allow_clear_srtp_keys
// restores the old behaviour: nothing is refused for its keys and nothing is forced to plain RTP. It is off unless set.
func TestAllowClearSRTPKeysSwitchesTheKeyRulesOff(t *testing.T) {
	if f := mediaFlags(config.Trunk{Transport: "udp"}, true); f != "" {
		t.Errorf("flags with the option set: %q", f)
	}
	c := withTLS()
	c.Security.AllowClearSRTPKeys = true
	r := mustRender(t, c)
	a := r["routes.cfg"] + r["kamailio.cfg"]
	for _, bad := range []string{`jsdt_run("osbc_keys");`, `$dlg_var(cplain) = "1";`} {
		if strings.Contains(a, bad) {
			t.Errorf("%q is rendered with the option set", bad)
		}
	}
}

func withOCSP() config.Config {
	c := withTLS()
	c.TLSContexts[1].OCSPURL = "http://ocsp.example.net/"
	c.TLSContexts[1].OCSPCertFiles = []string{"/etc/osbc/tls/pbx-peer.pem"}
	return c
}

// A trunk whose context pins certificates for OCSP refuses a connection whose certificate the answers say is revoked (or whose answer has ended): the check is
// part of the certificate gate, so the probe and the reply of a call both apply it.
func TestAnOCSPTrunkRefusesARevokedCertificateInItsCertificateGate(t *testing.T) {
	f := mustRender(t, withOCSP())
	if !strings.Contains(f["kamailio.cfg"], `"htable", "ocspbad=>`) {
		t.Error("no table of the refused certificates is declared")
	}
	r := f["routes.cfg"]
	i := strings.Index(r, "route[TLSNAME]")
	if i < 0 {
		t.Fatal("no certificate gate")
	}
	gate := r[i:]
	if j := strings.Index(gate, "route[TLSREPLY]"); j > 0 {
		gate = gate[:j]
	}
	for _, want := range []string{`"carrier|"`, "tls_peer_serial", "ocspbad", "$var(ocspk)"} {
		if !strings.Contains(gate, want) {
			t.Errorf("the certificate gate does not hold %q", want)
		}
	}
	// the check comes before any name is accepted
	if strings.Index(gate, "ocspbad") > strings.Index(gate, "$var(nameok) = 1") {
		t.Error("a name is accepted before the revocation answers are looked at")
	}
}

func TestWithoutOCSPNoRevocationTableIsRendered(t *testing.T) {
	f := mustRender(t, withTLS())
	if strings.Contains(f["kamailio.cfg"], "ocspbad") || strings.Contains(f["routes.cfg"], "ocspbad") {
		t.Error("the table appears without OCSP")
	}
}

func TestOnlyTheTrunksOfAnOCSPContextAreChecked(t *testing.T) {
	c := withOCSP()
	c.TLSContexts = append(c.TLSContexts, config.TLSContext{Name: "other", CAFile: "/etc/osbc/tls/other-ca.pem"})
	c.Trunks = append(c.Trunks, config.Trunk{Name: "pbx2", Host: "pbx2.example.com", Port: 5071, Transport: "tls", TLSContext: "other", Sources: []string{"192.0.2.77"}})
	r := mustRender(t, c)["routes.cfg"]
	if strings.Contains(r, `"other|"`) {
		t.Error("a trunk of a context with no OCSP is looked up in the table")
	}
	if !strings.Contains(r, `"carrier|"`) {
		t.Error("the trunk of the OCSP context is not checked")
	}
}

// The key is a variable of its own: the reply route keeps a flag in $var(ok) and a string there would end its tests.
func TestTheOCSPKeyDoesNotUseAVariableTheRoutesKeepAFlagIn(t *testing.T) {
	r := mustRender(t, withOCSP())
	for name, text := range r {
		if strings.Contains(text, "tls_peer_serial") && strings.Contains(text, "$var(ok) = \"carrier|") {
			t.Errorf("%s keeps the key in $var(ok)", name)
		}
	}
	if strings.Contains(r["routes.cfg"], "tls_peer_serial{s.tolower}") {
		t.Error("the serial is a decimal number: there is no case to fold")
	}
}
