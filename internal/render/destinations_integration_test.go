// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// elsewhere stands for the address of the element while the configuration is checked: a commit refuses the SBC's own, and in the harness every peer shares the
// SBC's container.
const elsewhere = "198.51.100.77"

// elementAt has the first trunk send its calls to one element too, at this port of the SBC's container: the configuration names elsewhere, and the second
// function puts the container's address in its place in the rendered files.
func elementAt(port string) (func(*config.Config), func(Files)) {
	ip := ""
	return func(c *config.Config) {
			ip = c.Listen.Address
			c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: elsewhere, Ports: []string{port}, Protocols: []string{"sip-udp"}}}}}
			c.Trunks[0].ProxySets, c.Trunks[0].SendToProxySets = []string{"nodes"}, true
		}, func(f Files) {
			for name, text := range f {
				f[name] = strings.ReplaceAll(text, elsewhere, ip)
			}
		}
}

// The script and the list of destinations are read by the real signalling service: addresses, a host name and a TLS trunk.
func TestRenderedDestinationsPassKamailioCheck(t *testing.T) {
	checkWithKamailio(t, mustRender(t, sending()))
	two := sending()
	two.Listen.Addresses = []string{"192.0.2.20"}
	// with several listen addresses, a trunk known by name says which addresses it sends from
	for i := range two.Trunks {
		if net.ParseIP(two.Trunks[i].Host) == nil && len(two.Trunks[i].Sources) == 0 {
			two.Trunks[i].Sources = []string{"198.51.100.20"}
		}
	}
	two.Emergency = &config.Emergency{Numbers: []string{"911"}}
	checkWithKamailio(t, mustRender(t, two))
	tls := withTLS()
	i := slices.IndexFunc(tls.Trunks, func(t config.Trunk) bool { return t.Transport == "tls" })
	tls.Trunks[i].Host, tls.Trunks[i].TLSServerName = "203.0.113.20", "pbx.example.com"
	checkWithKamailio(t, mustRender(t, sendingToSets(tls, i, 5061)))
}

// A call goes to the element as it would to an alternate: when the trunk's own address refuses it with 503, and when it stops answering its probes.
func TestACallFailsOverToAnElementOfAProxySet(t *testing.T) {
	cfg, place := elementAt("5081")
	s := startSBCConfig(t, cfg, place)
	got := s.probeAsyncFor(200*time.Second, "failover")()
	for _, want := range []string{
		"c1=pri:200 caller=SIP/2.0_200_OK",
		"c2=pri:503>sec:200 caller=SIP/2.0_200_OK invite_has_record_route=true media_anchored=true bye_at_answering_address=ok",
		"c3=sec:200 caller=SIP/2.0_200_OK",
		"c4=pri:200 caller=SIP/2.0_200_OK",
		"c5=pri:200 caller=SIP/2.0_200_OK",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
}

// A trunk that answers calls and no OPTIONS, with an element that answers nothing: the call still reaches the trunk, as it did before the choice. The mutation
// without the second entry of the trunk's address shows that the probe sees the difference.
func TestATrunkThatAnswersNoOptionsStillGetsItsCalls(t *testing.T) {
	cfg, place := elementAt("5081")
	got := startSBCConfig(t, cfg, place).probeAsyncFor(100*time.Second, "last-resort")()
	if !strings.Contains(got, "p1=pri:200 caller=SIP/2.0_200_OK") {
		t.Errorf("the call did not reach the trunk: %s", got)
	}
	weak := startSBCConfig(t, cfg, func(f Files) {
		place(f)
		lines := strings.SplitAfter(f["dispatcher.list"], "\n")
		without := slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return strings.Contains(l, lastMark) })
		if len(without) == len(lines) {
			t.Fatal("the last address is not in the list; update this test")
		}
		f["dispatcher.list"] = strings.Join(without, "")
	})
	if got := weak.probeAsyncFor(100*time.Second, "last-resort")(); strings.Contains(got, "p1=pri:200") {
		t.Errorf("the probe cannot tell: %s", got)
	}
}

// An emergency call to a UDP trunk with no alternates tries the trunk's address first although its probes say it is down, and moves to the element when it says
// nothing: the script puts that address at the head of the dispatcher's list ($xavp(_dsdst_)), where ds_next_dst drops it and takes the element. The mutation
// without that line shows that the probe sees whether it does.
func TestAnEmergencyCallTriesASilentTrunkAndThenTheElement(t *testing.T) {
	element, place := elementAt("5081")
	cfg := func(c *config.Config) {
		element(c)
		c.Routes = append(c.Routes, config.Route{Name: "e911", Prefix: "911", Trunk: c.Trunks[0].Name})
		c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: 100, MaxPerSourcePerSec: 100, TrustedFrom: "trunks_and_allowed"}
	}
	got := startSBCConfig(t, cfg, place).probeAsyncFor(100*time.Second, "last-resort-911")()
	for _, want := range []string{"e1=sec:200 caller=SIP/2.0_200_OK", "bye_at_answering_address=ok", "trunk_tried_first=true"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in\n%s", want, got)
		}
	}
	weak := startSBCConfig(t, cfg, func(f Files) {
		place(f)
		lines := strings.SplitAfter(f["routes.cfg"], "\n")
		without := slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return strings.Contains(l, "$xavp(_dsdst_=>uri) =") })
		if len(without) == len(lines) {
			t.Fatal("the trunk's address is not put into the dispatcher's list; update this test")
		}
		f["routes.cfg"] = strings.Join(without, "")
	})
	if got := weak.probeAsyncFor(100*time.Second, "last-resort-911")(); strings.Contains(got, "e1=sec:200") {
		t.Errorf("the probe cannot tell: %s", got)
	}
}

// A TLS trunk with a host-name element: the certificate gate looks the address up by the name, so it runs before route[ALT_RURI] puts the address in its place.
// The trunk's own address shows the wrong certificate at first, so the first call gets through only if the gate finds the element. The mutation with the rewrite
// back in front of the gate shows that the probe sees the order.
func TestAHostNameElementOfATLSTrunkPassesTheCertificateGate(t *testing.T) {
	cfg := func(c *config.Config) {
		trunkConfig("pbx.test")(c)
		c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: "nodes.test", Ports: []string{"5072"}, Protocols: []string{"sip-tls"}}}}}
		c.Trunks[0].ProxySets, c.Trunks[0].SendToProxySets = []string{"nodes"}, true
	}
	start := func(post func(Files)) string {
		s := newSBC(t)
		if out, err := s.exec("sh", "-c", `printf '%s nodes.test\n' "$1" >> /etc/hosts`, "sh", s.ip); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		s.boot(cfg, post, prepPKI(t))
		return s.probe("tls-alt")
	}
	got := start(nil)
	for _, want := range []string{"c1=alt ", "c2=pri>alt ", "c3=pri>alt "} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
	early := func(f Files) {
		const gate = "\t\t$var(tlsn) = 0;\n"
		if !strings.Contains(f["routes.cfg"], gate) {
			t.Fatal("the gate is not in the script; update this test")
		}
		f["routes.cfg"] = strings.Replace(f["routes.cfg"], gate, "\t\troute(ALT_RURI);\n"+gate, 1)
	}
	if got := start(early); strings.Contains(got, "c1=alt ") {
		t.Errorf("the probe cannot tell the order: %q", got)
	}
}
