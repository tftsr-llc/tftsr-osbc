// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestOnlyAnAdministratorAsksForASwitchoverAndItIsAudited(t *testing.T) {
	calls := 0
	h := newHarnessWith(t, func(d *Deps) {
		d.Switchover = func(context.Context) error { calls++; return nil }
	})
	for _, who := range []string{"oscar", "vera", "ada"} {
		if res := h.do("POST", "/v1/ha/switchover", h.login(who), nil); res.status != 403 {
			t.Errorf("%s: %d", who, res.status)
		}
	}
	if res := h.do("POST", "/v1/ha/switchover", "", nil); res.status != 401 || calls != 0 {
		t.Errorf("no token: %d %d", res.status, calls)
	}
	res := h.do("POST", "/v1/ha/switchover", h.login("alice"), nil)
	if res.status != 200 || res.json(t)["state"] != "asked" || calls != 1 {
		t.Fatalf("%d %s %d", res.status, res.body, calls)
	}
	if !strings.Contains(h.auditText(), "ha.switchover") {
		t.Error("not in the audit log")
	}
}

func TestASwitchoverTheNodeRefusesGivesItsReason(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) {
		d.Switchover = func(context.Context) error { return &SwitchRefused{Reason: "the standby does not reach the gateway"} }
	})
	res := h.do("POST", "/v1/ha/switchover", h.login("alice"), nil)
	if res.status != 409 || !strings.Contains(string(res.body), "gateway") {
		t.Errorf("%d %s", res.status, res.body)
	}
}

func TestASwitchoverThatCannotBeAskedIsSaidSo(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) {
		d.Switchover = func(context.Context) error {
			return errors.New("dial unix /run/osbc-ha-sync/control.sock: connect: no such file")
		}
	})
	res := h.do("POST", "/v1/ha/switchover", h.login("alice"), nil)
	if res.status != 503 || strings.Contains(string(res.body), "/run/") {
		t.Errorf("%d %s", res.status, res.body)
	}
	h2 := newHarness(t)
	if res := h2.do("POST", "/v1/ha/switchover", h2.login("alice"), nil); res.status != 404 {
		t.Errorf("no pair: %d %s", res.status, res.body)
	}
}

func TestASwitchoverAskedOnTheStandbyIsAuditedAsForwarded(t *testing.T) {
	h := newHarnessWith(t, func(d *Deps) {
		d.Switchover = func(context.Context) error { return nil }
		d.Role = func() (string, bool, error) { return "standby", true, nil }
	})
	if res := h.do("POST", "/v1/ha/switchover", h.login("alice"), nil); res.status != 200 || res.json(t)["state"] != "asked" {
		t.Fatalf("%d %s", res.status, res.body)
	}
	a := h.auditText()
	if !strings.Contains(a, "forwarded") || !strings.Contains(a, "standby") || !strings.Contains(a, "alice") {
		t.Errorf("%s", a)
	}
}
