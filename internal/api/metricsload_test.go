// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The load of the node and the place in the pair are metrics too (the dashboards chart them): calls up, the use of the signalling service's memory and of the
// relay's ports, whether the node takes calls, and for a node of a pair its role, its term and the heartbeat paths to its peer.
func TestTheMetricsCarryTheLoadOfTheNode(t *testing.T) {
	h, _, st := metricsHarness(t)
	st.Dialogs = &sigstatus.DialogsInfo{Time: h.clk.now(), Count: 7}
	st.Shmem = &sigstatus.MemUsage{Used: 30, Total: 100, Percent: 30}
	st.Ports = &sigstatus.PortUsage{Used: 5, Total: 10, Percent: 50}
	zero, refuse := 0, 503
	st.Maintenance = &zero
	st.Media = &sigstatus.MediaInfo{Incomplete: true, Unexpected: relay.MediaReport{Total: 3}, Changed: relay.MediaReport{Total: 4}}
	m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	for key, want := range map[string]string{
		"osbc_calls_up": "7", "osbc_signalling_memory_used_percent": "30", "osbc_media_relay_ports_used_percent": "50", "osbc_signalling_quiesced": "0",
		"osbc_media_source_unexpected_total": "3", "osbc_media_source_changed_total": "4", "osbc_media_source_watch_incomplete": "1",
	} {
		if m[key] != want {
			t.Errorf("%s = %q, want %q", key, m[key], want)
		}
	}
	st.Maintenance = &refuse
	m = parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	if m["osbc_signalling_quiesced"] != "1" {
		t.Errorf("quiesced = %q", m["osbc_signalling_quiesced"])
	}
}

// What the node cannot say is left out, never shown as a zero: a listing of the dialogs that is old is no count of calls.
func TestTheLoadMetricsAreLeftOutWhenTheyAreNotKnown(t *testing.T) {
	h, _, st := metricsHarness(t)
	st.Dialogs = &sigstatus.DialogsInfo{Time: h.clk.now().Add(-10 * time.Minute), Count: 7}
	m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	for k := range m {
		for _, n := range []string{"osbc_calls_up", "osbc_signalling_memory_used_percent", "osbc_media_relay_ports_used_percent", "osbc_signalling_quiesced", "osbc_media_source_", "osbc_ha_"} {
			if strings.HasPrefix(k, n) {
				t.Errorf("%s is shown though nothing is known", k)
			}
		}
	}
}

func TestTheMetricsCarryThePlaceInThePair(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) { d.HAInfo = func() HAInfo { return pairInfo() } })
	m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	for key, want := range map[string]string{
		"osbc_ha_active": "1", "osbc_ha_term": "7", `osbc_ha_peer_path_up{path="link"}`: "1", `osbc_ha_peer_path_up{path="second"}`: "1",
	} {
		if m[key] != want {
			t.Errorf("%s = %q, want %q", key, m[key], want)
		}
	}
	// the standby, with a path that is down, and a role that is not known
	h = newHarnessWith(t, func(d *Deps) {
		d.HAInfo = func() HAInfo {
			i := pairInfo()
			i.Role = "standby"
			i.Pair.Peer.Paths[1].Up = false
			return i
		}
	})
	m = parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	if m["osbc_ha_active"] != "0" || m[`osbc_ha_peer_path_up{path="second"}`] != "0" {
		t.Errorf("%v", m)
	}
	h = newHarnessWith(t, func(d *Deps) {
		d.HAInfo = func() HAInfo { i := pairInfo(); i.Role, i.Pair = "unknown", nil; return i }
	})
	m = parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	for k := range m {
		if strings.HasPrefix(k, "osbc_ha_") {
			t.Errorf("%s is shown for a pair whose state is not known", k)
		}
	}
	// a node that is not in a pair has none of it
	h = newHarnessWith(t, func(d *Deps) { d.HAInfo = func() HAInfo { return HAInfo{} } })
	m = parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
	for k := range m {
		if strings.HasPrefix(k, "osbc_ha_") {
			t.Errorf("%s on a node that is not in a pair", k)
		}
	}
}

func TestTheMetricsAndTheOverviewSayHowManyCallsTheStandbyLacks(t *testing.T) {
	for _, c := range []struct {
		media             *ha.PairMedia
		compared, missing string
	}{{&ha.PairMedia{State: ha.MediaIncomplete, Missing: 4, Emergency: 1}, "1", "4"}, {&ha.PairMedia{State: ha.MediaComplete}, "1", "0"}, {&ha.PairMedia{State: ha.MediaNotCompared}, "0", ""}, {nil, "", ""}} {
		mut := func(d *Deps) { d.HAInfo = func() HAInfo { i := pairInfo(); i.Pair.Media = c.media; return i } }
		h := newHarnessWith(t, mut)
		m := parseProm(t, string(h.do("GET", "/v1/metrics", h.login("vera"), nil).body))
		if m["osbc_ha_media_compared"] != c.compared || m["osbc_ha_media_missing_calls"] != c.missing {
			t.Errorf("%+v: %q %q", c.media, m["osbc_ha_media_compared"], m["osbc_ha_media_missing_calls"])
		}
		v, ok := overviewHA(t, mut)["media"].(map[string]any)
		if ok != (c.media != nil) || ok && v["state"] != c.media.State {
			t.Errorf("%+v: %v", c.media, v)
		}
	}
}
