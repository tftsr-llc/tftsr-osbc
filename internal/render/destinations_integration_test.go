// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// elementAt has the first trunk send its calls to one element too, at the SBC's container and port. (A commit refuses the SBC's own address; the harness, where
// every peer shares the container, renders without that check.)
func elementAt(port string) func(*config.Config) {
	return func(c *config.Config) {
		c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: c.Listen.Address, Ports: []string{port}, Protocols: []string{"sip-udp"}}}}}
		c.Trunks[0].ProxySets, c.Trunks[0].SendToProxySets = []string{"nodes"}, true
	}
}

// The script and the list of destinations are read by the real signalling service: addresses, a host name and a TLS trunk.
func TestRenderedDestinationsPassKamailioCheck(t *testing.T) {
	checkWithKamailio(t, mustRender(t, sending()))
	two := sending()
	two.Listen.Addresses = []string{"192.0.2.20"}
	two.Emergency = &config.Emergency{Numbers: []string{"911"}}
	checkWithKamailio(t, mustRender(t, two))
	tls := withTLS()
	i := slices.IndexFunc(tls.Trunks, func(t config.Trunk) bool { return t.Transport == "tls" })
	tls.Trunks[i].Host, tls.Trunks[i].TLSServerName = "203.0.113.20", "pbx.example.com"
	checkWithKamailio(t, mustRender(t, sendingToSets(tls, i, 5061)))
}

// A call goes to the element as it would to an alternate: when the trunk's own address refuses it with 503, and when it stops answering its probes.
func TestACallFailsOverToAnElementOfAProxySet(t *testing.T) {
	s := startSBCConfig(t, elementAt("5081"), nil)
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
	got := startSBCConfig(t, elementAt("5081"), nil).probeAsyncFor(100*time.Second, "last-resort")()
	if !strings.Contains(got, "p1=pri:200 caller=SIP/2.0_200_OK") {
		t.Errorf("the call did not reach the trunk: %s", got)
	}
	weak := startSBCConfig(t, elementAt("5081"), func(f Files) {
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
