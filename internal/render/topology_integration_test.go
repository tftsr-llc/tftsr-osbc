// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func topologyOn(c *config.Config) { c.TopologyHiding = &config.TopologyHiding{} }

// topologyWant is what the topology call reports when each side sees nothing of the other's network and the dialog goes on all the same (test/siprobe/topology.go).
const topologyWant = "invite_internal=none invite_contact=true 180_internal=none 200_internal=none 200_vias_restored=true 200_own_record_route=true 200_contact=true " +
	"ack_uri=true ack_internal=none reinvite_uri=true reinvite_internal=none reinvite_route=true reinvite_200_internal=none bye_uri=true bye_internal=none bye_route=true bye_200=true"

// More proxies than one in front of the caller, in lines of their own and in one line, and one whose name holds a comma: each comes back to the caller once, and is on the route of what the SBC sends it.
func TestTopologyHidingGivesEveryProxyOfTheCallerBack(t *testing.T) {
	for scenario, n := range map[string]string{"topology-proxies": "3", "topology-quoted": "1"} {
		s := startSBCConfig(t, topologyOn, nil)
		want := strings.Replace(topologyWant, "200_own_record_route=true", "200_own_record_route=true 200_proxies="+n, 1)
		want = strings.Replace(want, "bye_200=true", "bye_proxies="+n+" bye_200=true", 1)
		if got := s.probe(scenario); got != want {
			t.Errorf("%s: got  %q\nwant %q", scenario, got, want)
		}
	}
}

func TestTopologyHidingKeepsTheAddressesOfEachSideFromTheOtherAndTheDialogGoesOn(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	if got := s.probe("topology"); got != topologyWant {
		t.Errorf("got  %q\nwant %q", got, topologyWant)
	}
}

// Without the section the addresses cross as they always did: the probe does see them, so its "none" above is a finding and not a blind spot.
func TestWithoutTopologyHidingTheProbeSeesTheAddressesOfTheOtherSide(t *testing.T) {
	skipWhenTopologyIsForced(t, "it is the control: the addresses are not hidden in it")
	s := startSBC(t, nil)
	got := s.probe("topology")
	for _, w := range []string{"invite_internal=Via+Record-Route+Contact", "invite_contact=false", "180_internal=Record-Route+Contact", "200_internal=Record-Route+Contact", "200_contact=false"} {
		if !strings.Contains(got, w) {
			t.Errorf("the probe did not see %q, got %q", w, got)
		}
	}
	// the dialog works with or without the masking
	for _, w := range []string{"200_vias_restored=true", "ack_uri=true", "reinvite_uri=true", "bye_uri=true", "bye_200=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold without the masking, got %q", w, got)
		}
	}
}

// Mutation: the hiding taken out of the script is seen by the probe.
func TestTheTopologyProbeNoticesAMaskingThatDoesNotWork(t *testing.T) {
	s := startSBCConfig(t, topologyOn, func(f Files) {
		f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], "route(TOPO_OUT);", "$var(topomut) = 0;")
		f["kamailio.cfg"] = strings.ReplaceAll(f["kamailio.cfg"], "route(TOPO_IN);", "$var(topomut) = 0;")
	})
	if got := s.probe("topology"); !strings.Contains(got, "invite_internal=Via+Record-Route+Contact") {
		t.Errorf("the probe did not see an unmasked call: %q", got)
	}
}

// The NENA preservation guarantee holds with the masking on: the headers and the parts cross as sent, in both directions, in every request and answer. The
// Contact is the one header that is masked, and the comparison leaves it out.
func TestNENAHeadersAndPartsCrossUnchangedWhileTheTopologyIsHidden(t *testing.T) {
	for _, scenario := range []string{"nena-plain-hidden", "nena-marked-hidden"} {
		s := startSBCConfig(t, func(c *config.Config) {
			emergencyCfg(100, 100, "")(c)
			topologyOn(c)
		}, nil)
		if miss := nenaMissing(s.probe(scenario), nenaCallWant); len(miss) > 0 {
			t.Errorf("%s: %v did not hold", scenario, miss)
		}
	}
}

// The multipart shapes cross with only the SDP rewritten while the topology is hidden too.
func TestNENAMultipartShapesCrossWhileTheTopologyIsHidden(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	for _, sh := range []string{"first", "last+quoted+pre+epi", "big", "retx", "big+retx"} {
		got := s.probe("nena-shape:" + sh)
		if !strings.Contains(got, "invite_headers=none invite_body=true invite_anchored=true invite_ct=true") {
			t.Errorf("%s: %q", sh, got)
		}
		if strings.Contains(sh, "retx") && !strings.Contains(got, "retx_same_body=true retx_has_pidf=true") {
			t.Errorf("%s: the answer sent a second time lost its parts: %q", sh, got)
		}
	}
}

// Values that are not the dialog's own in a request of the call (a Request-URI and a route line that name another address, a victim named beside them) are not
// followed: nothing reaches the address named, and the request that is relayed goes to the peer of the dialog, at the address that peer gave. The call goes
// on and its own BYE ends it.
func TestForgedAddressesInARequestOfTheCallReachNobodyAndTheCallGoesOn(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	got := s.probe("topology-forged")
	t.Logf("forged: %s", got)
	for _, w := range []string{"garbled_uri_victim=none", "garbled_route_victim=none", "victim_victim=none", "bye_ok=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
	for _, f := range strings.Fields(got) {
		if k, v, _ := strings.Cut(f, "="); strings.HasSuffix(k, "_trunk") && v != "none" && !strings.HasSuffix(v, ":real") {
			t.Errorf("%s: the peer got a request that is not at its own address: %q", k, got)
		}
	}
}

// A Contact that is more than one (a second line, a list in one line) in a request of the dialog and in its answers is cut to the first before the module
// masks it: the module masks the first address and the others would cross in the clear.
func TestMoreThanOneContactDoesNotShowTheOtherAddresses(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	want := "lines_request_internal=none lines_200_internal=none list_request_internal=none list_200_internal=none bye_ok=true"
	if got := s.probe("topology-contacts"); !strings.HasSuffix(got, want) {
		t.Errorf("got  %q\nwant ...%q", got, want)
	}
}

// The edges the review of the design named: an OPTIONS inside the dialog is the far side's, an ACK with no Route and a victim reaches nobody, and a copy of the
// trunk's 200 with a Via of its own is not followed. The call goes on.
func TestTheEdgesOfTheTopologyHidingHold(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	got := s.probe("topology-edges")
	for _, w := range []string{"options_reaches_trunk=true", "options_200_to_caller=true", "noroute_ack_victim=false", "late_injected_victim=false", "late_injected_caller=false", "bye_ok=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

// A caller that writes where an answer is to go in its Via (received, rport) is not obeyed by the copy of the trunk's 200 that comes late: it goes to the address
// the INVITE came from.
func TestACallerCannotSteerTheLateCopyOfAnAnswerByItsViaLine(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	got := s.probe("topology-via-steer")
	for _, w := range []string{"late_victim=false", "late_caller=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
		}
	}
}

// A call the SBC ends itself (an operator, the call cap, a missing ACK, a preemption) is ended by what the dialog module holds of each side: the real Contact it
// gave and the route its own proxy asked for. The addresses are not reachable in the test, so what the module holds is read.
func TestTheDialogHoldsTheRealContactAndRouteOfEachSideWhileTheTopologyIsHidden(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	result := s.probeAsync("topology-sbc-ends")
	s.waitFor("established", 20*time.Second)
	list := s.kamcmd("dlg.list")
	s.signal("continue")
	_ = result()
	for _, w := range []string{"sip:trunk@10.88.0.9:5080", "10.88.0.1", "sip:caller@10.77.0.5:5070", "10.77.1.1"} {
		if !strings.Contains(list, w) {
			t.Errorf("the dialog does not hold %q:\n%s", w, list)
		}
	}
}

// The same when the trunk's answer has a body and no Content-Length: the length is made right after the lines were changed, and the dialog still holds what the
// trunk gave, not what the SBC gave the caller in its place.
func TestTheDialogHoldsTheRealContactOfATrunkThatSentNoContentLengthWhileTheTopologyIsHidden(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	result := s.probeAsync("topology-sbc-ends-nocl")
	s.waitFor("established", 20*time.Second)
	list := s.kamcmd("dlg.list")
	s.signal("continue")
	_ = result()
	for _, w := range []string{"sip:trunk@10.88.0.9:5080", "10.88.0.1"} {
		if !strings.Contains(list, w) {
			t.Errorf("the dialog does not hold %q:\n%s", w, list)
		}
	}
}
