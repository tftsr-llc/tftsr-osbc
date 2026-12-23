// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func TestOverviewGivesTheStateOfTheNodeToAnyoneWhoMayReadTheStatus(t *testing.T) {
	code := 503
	h := newHarnessWith(t, func(d *Deps) {
		d.Signalling = func() (sigstatus.Status, error) {
			return sigstatus.Status{
				Kamailio:    sigstatus.Service{Present: true, Active: true, State: "active"},
				Relay:       sigstatus.Service{Present: true, Active: false, State: "failed"},
				Maintenance: &code,
				Dialogs:     &sigstatus.DialogsInfo{Time: d.Now(), Count: 7},
				Shmem:       &sigstatus.MemUsage{Percent: 12},
				Ports:       &sigstatus.PortUsage{Used: 14, Total: 1000, Percent: 1},
			}, nil
		}
		d.Role = func() (string, bool, error) { return "active", true, nil }
	})
	if r := h.do("GET", "/v1/overview", "", nil); r.status != 401 {
		t.Errorf("no token: %d", r.status)
	}
	if r := h.do("GET", "/v1/overview", h.login("ada"), nil); r.status != 403 {
		t.Errorf("an auditor holds no status.read: %d", r.status)
	}
	for _, who := range []string{"vera", "oscar", "alice"} {
		r := h.do("GET", "/v1/overview", h.login(who), nil)
		if r.status != 200 {
			t.Fatalf("%s: %d %s", who, r.status, r.body)
		}
		j := r.json(t)
		sig, _ := j["signalling"].(map[string]any)
		rel, _ := j["media_relay"].(map[string]any)
		ha, _ := j["ha"].(map[string]any)
		if sig["state"] != "up" || rel["state"] != "down" {
			t.Errorf("%s: services %v %v", who, sig, rel)
		}
		if j["taking_calls"] != "no" || j["calls"] != float64(7) || j["refusing_code"] != float64(503) {
			t.Errorf("%s: calls %v refusing %v", who, j["calls"], j["refusing_code"])
		}
		if ha["configured"] != true || ha["role"] != "active" {
			t.Errorf("%s: ha %v", who, ha)
		}
		if m, _ := j["memory_percent"].(float64); m != 12 {
			t.Errorf("memory %v", j["memory_percent"])
		}
		if p, _ := j["ports_percent"].(float64); p != 1 {
			t.Errorf("ports %v", j["ports_percent"])
		}
	}
}

func TestOverviewSaysUnknownWhenTheServicesCannotBeRead(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) {
		d.Signalling = func() (sigstatus.Status, error) { return sigstatus.Status{}, errors.New("stale") }
		d.Role = func() (string, bool, error) { return "", true, errors.New("no current status") }
	})
	j := h.do("GET", "/v1/overview", h.login("vera"), nil).json(t)
	sig, _ := j["signalling"].(map[string]any)
	ha, _ := j["ha"].(map[string]any)
	if sig["state"] != "unknown" {
		t.Errorf("signalling %v", sig)
	}
	if _, has := j["calls"]; has {
		t.Errorf("a count of calls that is not known must be left out: %v", j["calls"])
	}
	if ha["configured"] != true || ha["role"] != "unknown" {
		t.Errorf("ha %v", ha)
	}
}

func TestOverviewOfAHostWithoutAPair(t *testing.T) {
	h := newHarness(t)
	j := h.do("GET", "/v1/overview", h.login("vera"), nil).json(t)
	ha, _ := j["ha"].(map[string]any)
	if ha["configured"] != false {
		t.Errorf("ha %v", ha)
	}
}

func TestOverviewDoesNotSayItTakesCallsWhenThatIsNotKnown(t *testing.T) {
	zero := 0
	h := newHarnessWith(t, func(d *Deps) {
		d.Signalling = func() (sigstatus.Status, error) {
			return sigstatus.Status{Kamailio: sigstatus.Service{Present: true, Active: true}, Relay: sigstatus.Service{Present: true, Active: true}}, nil // Maintenance nil: not known
		}
	})
	if j := h.do("GET", "/v1/overview", h.login("vera"), nil).json(t); j["taking_calls"] != "unknown" {
		t.Errorf("a quiesce state that is not known: %v", j["taking_calls"])
	}
	h2 := newHarnessWith(t, func(d *Deps) {
		d.Signalling = func() (sigstatus.Status, error) {
			return sigstatus.Status{Kamailio: sigstatus.Service{Present: true, Active: true}, Maintenance: &zero}, nil
		}
	})
	if j := h2.do("GET", "/v1/overview", h2.login("vera"), nil).json(t); j["taking_calls"] != "yes" {
		t.Errorf("a service that takes calls: %v", j["taking_calls"])
	}
	h3 := newHarnessWith(t, func(d *Deps) {
		d.Signalling = func() (sigstatus.Status, error) {
			return sigstatus.Status{Kamailio: sigstatus.Service{Present: true, Active: false}, Maintenance: &zero}, nil
		}
	})
	if j := h3.do("GET", "/v1/overview", h3.login("vera"), nil).json(t); j["taking_calls"] != "no" {
		t.Errorf("a signalling service that is down takes none: %v", j["taking_calls"])
	}
}

func TestOverviewLeavesOutACallCountThatIsOld(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) {
		d.Signalling = func() (sigstatus.Status, error) {
			return sigstatus.Status{Kamailio: sigstatus.Service{Present: true, Active: true}, Dialogs: &sigstatus.DialogsInfo{Time: d.Now().Add(-10 * time.Minute), Count: 5}}, nil
		}
	})
	if j := h.do("GET", "/v1/overview", h.login("vera"), nil).json(t); j["calls"] != nil {
		t.Errorf("a count listed ten minutes ago is not the calls that are up: %v", j["calls"])
	}
}

// The overview says "drained" when the maintenance does, and not because no call is counted: one may be being set up, or its media still flow.
func TestTheOverviewIsDrainedWhenTheMaintenanceSaysSo(t *testing.T) {
	r := newMaintRig(t)
	get := func() any {
		t.Helper()
		return r.do("GET", "/v1/overview", r.login("vera"), nil).json(t)["drained"]
	}
	if got := get(); got != nil {
		t.Errorf("a node in service is said to be drained or not: %v", got)
	}
	if err := r.sbc.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	r.sbc.published(0)
	if got := get(); got != true {
		t.Errorf("no call left: %v", got)
	}
	r.sbc.st.Dialogs.Listed = 1
	if got := get(); got != false {
		t.Errorf("a call being set up: %v", got)
	}
	r.sbc.published(0)
	r.sbc.st.Ports.Used = 2
	if got := get(); got != false {
		t.Errorf("media still flow: %v", got)
	}
}
