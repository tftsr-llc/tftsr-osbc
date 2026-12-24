// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

var takeoverBody = json.RawMessage(`{"confirm":"THE OTHER NODE IS POWERED OFF"}`)

func TestOnlyAnAdministratorWhoTypesThePhraseTakesOverAndItIsAudited(t *testing.T) {
	calls := 0
	h := newHarnessWith(t, func(d *Deps) {
		d.Takeover = func(context.Context) error { calls++; return nil }
		d.Role = func() (string, bool, error) { return "standby", true, nil }
	})
	for _, who := range []string{"oscar", "vera", "ada"} {
		if res := h.do("POST", "/v1/ha/takeover", h.login(who), takeoverBody); res.status != 403 {
			t.Errorf("%s: %d", who, res.status)
		}
	}
	if res := h.do("POST", "/v1/ha/takeover", "", takeoverBody); res.status != 401 {
		t.Errorf("no token: %d", res.status)
	}
	tok := h.login("alice")
	for _, bad := range []string{`{}`, `{"confirm":"yes"}`, `{"confirm":"the other node is powered off"}`} {
		if res := h.do("POST", "/v1/ha/takeover", tok, json.RawMessage(bad)); res.status != 422 || !strings.Contains(string(res.body), ha.TakeoverPhrase) {
			t.Errorf("%s: %d %s", bad, res.status, res.body)
		}
	}
	if calls != 0 {
		t.Fatalf("%d calls without the phrase", calls)
	}
	res := h.do("POST", "/v1/ha/takeover", tok, takeoverBody)
	if res.status != 200 || res.json(t)["state"] != "asked" || calls != 1 {
		t.Fatalf("%d %s %d", res.status, res.body, calls)
	}
	if a := h.auditText(); !strings.Contains(a, "ha.takeover") || !strings.Contains(a, "said that the other node is powered off") || !strings.Contains(a, "alice") {
		t.Errorf("the audit log: %s", a)
	}
}

func TestATakeoverThatIsRefusedOrCannotBeAskedSaysWhatToDo(t *testing.T) {
	var err error
	h := newHarnessWith(t, func(d *Deps) { d.Takeover = func(context.Context) error { return err } })
	err = &SwitchRefused{Reason: "node 1 is heard on the heartbeat paths, so it is not powered off"}
	tok := h.login("alice")
	if res := h.do("POST", "/v1/ha/takeover", tok, takeoverBody); res.status != 409 || !strings.Contains(string(res.body), "is heard") {
		t.Errorf("%d %s", res.status, res.body)
	}
	err = errors.New("dial unix /run/osbc-ha-sync/control.sock: no such file")
	if res := h.do("POST", "/v1/ha/takeover", tok, takeoverBody); res.status != 503 || strings.Contains(string(res.body), "/run/") || !strings.Contains(string(res.body), "ha takeover in the console") {
		t.Errorf("%d %s", res.status, res.body)
	}
	h2 := newHarness(t)
	if res := h2.do("POST", "/v1/ha/takeover", h2.login("alice"), takeoverBody); res.status != 404 {
		t.Errorf("no pair: %d", res.status)
	}
}

// The switchover on a standby whose active node is dead cannot be answered: the answer names the command that can.
func TestASwitchoverThatTheActiveNodeDoesNotAnswerNamesTheTakeover(t *testing.T) {
	role := "standby"
	h := newHarnessWith(t, func(d *Deps) {
		d.Switchover = func(context.Context) error { return errors.New("no answer") }
		d.Role = func() (string, bool, error) { return role, true, nil }
	})
	tok := h.login("alice")
	if res := h.do("POST", "/v1/ha/switchover", tok, nil); res.status != 503 || !strings.Contains(string(res.body), "Take over by hand") {
		t.Errorf("%d %s", res.status, res.body)
	}
	role = "active"
	if res := h.do("POST", "/v1/ha/switchover", tok, nil); res.status != 503 || strings.Contains(string(res.body), "by hand") {
		t.Errorf("%d %s", res.status, res.body)
	}
}

func TestTheOverviewShowsTheTakeover(t *testing.T) {
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	for _, tk := range []*ha.PairTakeover{nil, {State: "offered"}, {State: "failed", Since: &at, Reason: "node 1 was heard"}} {
		h := newHarnessWith(t, func(d *Deps) {
			d.HAInfo = func() HAInfo { i := pairInfo(); i.Pair.Takeover = tk; return i }
		})
		got, _ := h.do("GET", "/v1/overview", h.login("vera"), nil).json(t)["ha"].(map[string]any)
		v, _ := got["takeover"].(map[string]any)
		switch {
		case tk == nil && v != nil, tk != nil && (v["state"] != tk.State):
			t.Errorf("%+v: %v", tk, v)
		case tk != nil && tk.Since != nil && (v["reason"] != tk.Reason || v["since"] != "2026-12-23T10:00:00Z"):
			t.Errorf("%+v: %v", tk, v)
		}
	}
}
