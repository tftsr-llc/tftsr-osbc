// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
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

// What the pair does to the accounts of this node, for the notice of the page: numbers and a time, never a name (a viewer reads the overview).
func TestTheOverviewSaysWhatThePairDoesToTheAccounts(t *testing.T) {
	role, configured := "standby", true
	h := newHarnessWith(t, func(d *Deps) {
		d.HAInfo = func() HAInfo { return HAInfo{Configured: configured, NodeID: 2, Role: role} }
	})
	get := func(token string) any {
		t.Helper()
		return h.do("GET", "/v1/overview", token, nil).json(t)["ha"].(map[string]any)["accounts"]
	}
	token := h.login("vera")
	if got, _ := get(token).(map[string]any); got["state"] != "pending" {
		t.Errorf("a standby that took no users yet: %v", got)
	}
	for _, r := range []string{"active", "unknown", "promoting"} {
		role = r
		if got := get(token); got != nil {
			t.Errorf("%s: its accounts are not about to be replaced: %v", r, got)
		}
	}
	configured = false
	if got := get(token); got != nil {
		t.Errorf("no pair: %v", got)
	}
	role, configured = "standby", true

	other, err := auth.NewStoreCost(filepath.Join(t.TempDir(), "other", "auth.json"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if err := other.CreateUser(auth.System, "remote-admin", auth.RoleAdmin, "a long passphrase 1"); err != nil {
		t.Fatal(err)
	}
	doc, err := other.Export()
	if err != nil {
		t.Fatal(err)
	}
	users, err := h.srv.deps.Auth.Users(auth.System)
	if err != nil {
		t.Fatal(err)
	}
	had := len(users)
	if _, err := h.srv.deps.Auth.Adopt(doc); err != nil {
		t.Fatal(err)
	}
	out := OverviewResponse{}
	h.srv.accountsOfThePair(&out.HA, "standby")
	n := out.HA.Accounts
	if n == nil || n.State != "taken" || n.SetAside != had || n.Replaced != 0 || !n.Kept || n.Time == nil {
		t.Fatalf("%+v, %d users before", n, had)
	}
	b, _ := json.Marshal(n)
	if strings.Contains(string(b), "vera") || strings.Contains(string(b), "remote") {
		t.Errorf("a name is told: %s", b)
	}
}

// While the service waits for its calls before a restart, an ordinary new call is told to come back.
func TestTheOverviewSaysEmergencyCallsOnlyBeforeARestart(t *testing.T) {
	zero := 0
	st := sigstatus.Status{Kamailio: sigstatus.Service{Present: true, Changing: true, State: "deactivating"}, Maintenance: &zero}
	h := newHarnessWith(t, func(d *Deps) { d.Signalling = func() (sigstatus.Status, error) { return st, nil } })
	if j := h.do("GET", "/v1/overview", h.login("vera"), nil).json(t); j["taking_calls"] != "emergency_only" {
		t.Errorf("%v", j["taking_calls"])
	}
	if got := h.srv.snmpSnapshot().TakingCalls; got != "no" {
		t.Errorf("the MIB is given %q", got)
	}
	st.Kamailio.State = "activating"
	if j := h.do("GET", "/v1/overview", h.login("vera"), nil).json(t); j["taking_calls"] != "yes" {
		t.Errorf("%v", j["taking_calls"])
	}
}
