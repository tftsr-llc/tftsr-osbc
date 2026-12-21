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
				Dialogs:     &sigstatus.DialogsInfo{Time: time.Now(), Count: 7},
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
		if j["calls"] != float64(7) || j["refusing_code"] != float64(503) {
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
