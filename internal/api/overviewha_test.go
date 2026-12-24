// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func i64(n int64) *int64 { return &n }

func pairInfo() HAInfo {
	since := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	return HAInfo{
		Configured: true, NodeID: 1, Role: "active", Term: 7, PeerAddress: "172.16.0.2",
		VIPs: []string{"192.0.2.20/24"}, ManagementVIP: "10.0.0.20/24", FenceConfigured: true, FenceMethod: "redfish", OnFenceFailure: "hold",
		Pair: &ha.PairStatus{Peer: ha.PairPeer{Role: "standby", Quiesced: "no", Paths: []ha.PairPath{{Name: "link", Up: true, HeardAgoMS: i64(120)}, {Name: "second", Up: true, HeardAgoMS: i64(480)}}},
			Switchover: ha.PairSwitch{State: "idle"}, LastChange: &ha.PairChange{Time: since, Reason: "this node became active: the peer is silent and was fenced"}},
	}
}

func overviewHA(t *testing.T, mut func(*Deps)) map[string]any {
	t.Helper()
	h := newHarnessWith(t, mut)
	r := h.do("GET", "/v1/overview", h.login("vera"), nil)
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	ha, _ := r.json(t)["ha"].(map[string]any)
	return ha
}

func sigOK(d *Deps, maint *int) {
	d.Signalling = func() (sigstatus.Status, error) {
		return sigstatus.Status{Kamailio: sigstatus.Service{Present: true, Active: true}, Relay: sigstatus.Service{Present: true, Active: true}, Maintenance: maint}, nil
	}
}

func TestTheOverviewGivesTheWholePairForANodeOfOne(t *testing.T) {
	zero := 0
	got := overviewHA(t, func(d *Deps) {
		sigOK(d, &zero)
		d.HAInfo = func() HAInfo { return pairInfo() }
	})
	b, _ := json.Marshal(got)
	var want map[string]any
	if err := json.Unmarshal([]byte(`{
	  "configured": true, "role": "active", "node_id": 1, "term": 7,
	  "this_node": {"taking_calls": "yes", "quiesced": false},
	  "peer": {"address": "172.16.0.2", "state": "online",
	    "paths": [{"name": "link", "up": true, "last_heard_ms": 120}, {"name": "second", "up": true, "last_heard_ms": 480}],
	    "role": "standby", "taking_calls": "yes", "quiesced": false},
	  "vips": ["192.0.2.20/24"], "management_vip": "10.0.0.20/24", "holds_vips": true,
	  "fence": {"configured": true, "method": "redfish"}, "on_fence_failure": "hold",
	  "switchover": {"state": "idle"},
	  "last_change": {"time": "2026-12-20T10:00:00Z", "reason": "this node became active: the peer is silent and was fenced"}
	}`), &want); err != nil {
		t.Fatal(err)
	}
	wb, _ := json.Marshal(want)
	if string(b) != string(wb) {
		t.Errorf("\n got %s\nwant %s", b, wb)
	}
}

// Until the peer was heard on the addresses that a path has now, the overview says so for that path.
func TestTheOverviewSaysWhichPathWasNotHeardOnItsAddresses(t *testing.T) {
	got := overviewHA(t, func(d *Deps) {
		d.HAInfo = func() HAInfo {
			i := pairInfo()
			i.Pair.Peer.Paths[0] = ha.PairPath{Name: "link", Unproven: true}
			return i
		}
	})
	b, _ := json.Marshal(got["peer"])
	if want := `[{"name":"link","unproven":true,"up":false},{"last_heard_ms":480,"name":"second","up":true}]`; !strings.Contains(string(b), want) {
		t.Errorf("%s", b)
	}
}

func TestThePeerStateFollowsThePaths(t *testing.T) {
	for name, c := range map[string]struct {
		paths []ha.PairPath
		state string
	}{
		"both up":      {[]ha.PairPath{{Name: "link", Up: true}, {Name: "second", Up: true}}, "online"},
		"one up":       {[]ha.PairPath{{Name: "link", Up: false, HeardAgoMS: i64(9000)}, {Name: "second", Up: true}}, "degraded"},
		"none up":      {[]ha.PairPath{{Name: "link", Up: false}, {Name: "second", Up: false}}, "offline"},
		"no path seen": {nil, "unknown"},
	} {
		got := overviewHA(t, func(d *Deps) {
			d.HAInfo = func() HAInfo { i := pairInfo(); i.Pair.Peer.Paths = c.paths; return i }
		})
		peer, _ := got["peer"].(map[string]any)
		if peer["state"] != c.state {
			t.Errorf("%s: %v", name, peer["state"])
		}
	}
}

func TestTheQuiesceOfTheNodeAndOfThePeerShowAsTakingCalls(t *testing.T) {
	code := 503
	got := overviewHA(t, func(d *Deps) {
		sigOK(d, &code)
		d.HAInfo = func() HAInfo { i := pairInfo(); i.Pair.Peer.Quiesced = "yes"; return i }
	})
	tn, _ := got["this_node"].(map[string]any)
	peer, _ := got["peer"].(map[string]any)
	if tn["taking_calls"] != "no" || tn["quiesced"] != true || peer["taking_calls"] != "no" || peer["quiesced"] != true {
		t.Errorf("%v %v", tn, peer)
	}
	// the HA service's own word that this node is quiesced counts when the signalling status is not known
	got = overviewHA(t, func(d *Deps) {
		d.HAInfo = func() HAInfo { i := pairInfo(); i.Pair.Quiesced = true; return i }
	})
	tn, _ = got["this_node"].(map[string]any)
	if tn["quiesced"] != true || tn["taking_calls"] != "unknown" {
		t.Errorf("%v", tn)
	}
}

// A status that cannot be read, or is old, is never taken for a calm pair: everything the node cannot say is "unknown".
func TestAStatusThatIsNotKnownGivesUnknownEverywhere(t *testing.T) {
	got := overviewHA(t, func(d *Deps) {
		d.HAInfo = func() HAInfo {
			i := pairInfo()
			i.Role, i.Term, i.Pair = "unknown", 0, nil
			return i
		}
	})
	peer, _ := got["peer"].(map[string]any)
	tn, _ := got["this_node"].(map[string]any)
	if got["role"] != "unknown" || peer["state"] != "unknown" || peer["role"] != "unknown" || peer["taking_calls"] != "unknown" || peer["quiesced"] != false && peer["quiesced"] != nil ||
		tn["taking_calls"] != "unknown" || got["holds_vips"] != false {
		t.Errorf("%v", got)
	}
	if p, _ := peer["paths"].([]any); len(p) != 0 {
		t.Errorf("paths made up: %v", p)
	}
	sw, _ := got["switchover"].(map[string]any)
	if sw["state"] != "idle" && sw["state"] != "unknown" {
		t.Errorf("%v", sw)
	}
	if _, has := got["last_change"]; has {
		t.Error("a last change that nobody saw")
	}
	// the addresses and the policy are the configuration's: they are there whatever the status is
	if peer["address"] != "172.16.0.2" || got["management_vip"] != "10.0.0.20/24" || got["on_fence_failure"] != "hold" {
		t.Errorf("%v", got)
	}
}

func TestANodeThatIsNotInAPairKeepsTheShortForm(t *testing.T) {
	got := overviewHA(t, func(d *Deps) { d.HAInfo = func() HAInfo { return HAInfo{} } })
	if got["configured"] != false || len(got) != 1 {
		t.Errorf("%v", got)
	}
	// no source of the pair status at all: as before
	got = overviewHA(t, func(d *Deps) { d.Role = func() (string, bool, error) { return "standby", true, nil } })
	if got["configured"] != true || got["role"] != "standby" {
		t.Errorf("%v", got)
	}
	// no management address and no fence: the fields are absent or false
	got = overviewHA(t, func(d *Deps) {
		d.HAInfo = func() HAInfo {
			i := pairInfo()
			i.ManagementVIP, i.FenceConfigured, i.FenceMethod = "", false, ""
			return i
		}
	})
	if _, has := got["management_vip"]; has {
		t.Errorf("%v", got)
	}
	if f, _ := got["fence"].(map[string]any); f["configured"] != false || f["method"] != "" && f["method"] != nil {
		t.Errorf("%v", got["fence"])
	}
}

func TestASwitchoverThatIsUnderWayOrFailedShowsWithItsTime(t *testing.T) {
	at := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	for _, state := range []string{"in_progress", "failed"} {
		got := overviewHA(t, func(d *Deps) {
			d.HAInfo = func() HAInfo { i := pairInfo(); i.Pair.Switchover = ha.PairSwitch{State: state, Since: &at}; return i }
		})
		sw, _ := got["switchover"].(map[string]any)
		if sw["state"] != state || sw["since"] != "2026-12-20T11:00:00Z" {
			t.Errorf("%s: %v", state, sw)
		}
	}
}
