// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The key of the masking in the tests: 64 lower case hex characters, the same in every run so that a failure can be repeated.
const testTopologyKey = "5eed0000000000000000000000000000000000000000000000000000000c0de1"

func topologyOn(c *config.Config) { c.TopologyHiding = &config.TopologyHiding{} }

// topologyWant is what the topology call reports when each side sees nothing of the other's network and the dialog goes on all the same (test/siprobe/topology.go).
const topologyWant = "invite_internal=none invite_contact=true 180_internal=none 200_internal=none 200_vias_restored=true 200_own_record_route=true 200_contact=true " +
	"ack_uri=true ack_internal=none reinvite_uri=true reinvite_internal=none reinvite_200_internal=none bye_uri=true bye_internal=none bye_200=true"

func TestTopologyHidingKeepsTheAddressesOfEachSideFromTheOtherAndTheDialogGoesOn(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	if got := s.probe("topology"); got != topologyWant {
		t.Errorf("got  %q\nwant %q", got, topologyWant)
	}
}

// Without the section the addresses cross as they always did: the probe does see them, so its "none" above is a finding and not a blind spot.
func TestWithoutTopologyHidingTheProbeSeesTheAddressesOfTheOtherSide(t *testing.T) {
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

// Mutation: the masking taken out of the script one header at a time is seen by the probe.
func TestTheTopologyProbeNoticesAMaskingThatDoesNotWork(t *testing.T) {
	s := startSBCConfig(t, topologyOn, func(f Files) {
		f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], `loadmodule "topoh.so"`, "", 1)
		f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], `modparam("topoh", "mask_ip"`, `#modparam("topoh", "mask_ip"`, 1)
		f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], `modparam("topoh", "mask_callid", 0)`, "", 1)
		f[TopologyKeyFile] = ""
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

// Values the masking appears to have written but did not, and a victim named in a request of the call, reach nobody; the call goes on and its own BYE ends it.
func TestForgedMaskedValuesReachNobodyAndTheCallGoesOn(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	got := s.probe("topology-forged")
	t.Logf("forged: %s", got)
	for _, w := range []string{"garbled_uri_victim=none", "garbled_route_victim=none", "victim_victim=none", "victim_trunk=none", "bye_ok=true"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not hold: %q", w, got)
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

// The module reads its own setting as a URI when it starts, and `kamailio -c` does not start it: a mask address the module cannot read passes the check of the
// configuration and stops the service. The lines as rendered are started here, for both families.
func TestTheModuleStartsOnTheMaskAddressAsRendered(t *testing.T) {
	s := newSBC(t)
	for i, addr := range []string{"192.0.2.10", "2001:db8::10"} {
		head := topologyHead(config.Config{Listen: config.Listen{Address: addr}, TopologyHiding: &config.TopologyHiding{}})
		head = strings.Replace(head, `include_file "`+TopologyKeyFile+`"`, `modparam("topoh", "mask_key", "`+testTopologyKey+`")`, 1)
		cfg := "listen=udp:127.0.0.1:5099\nloadmodule \"tm.so\"\nloadmodule \"rr.so\"\nloadmodule \"sl.so\"\nloadmodule \"pv.so\"\nloadmodule \"textops.so\"\n" + head + "request_route { exit; }\n"
		name := "/work/topoh-" + string(rune('a'+i)) + ".cfg"
		if out, err := s.exec("sh", "-c", "cat > "+name+" <<'EOF'\n"+cfg+"EOF"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		out, _ := s.exec("sh", "-c", "timeout 3 kamailio -DD -E -f "+name+" 2>&1; true")
		if strings.Contains(out, "mask uri is invalid") || strings.Contains(out, "error while initializing modules") {
			t.Errorf("%s: the module does not start on %q:\n%s", addr, head, out)
		}
	}
}
