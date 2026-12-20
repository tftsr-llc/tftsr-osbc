// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

func TestTheSwitchoverIsAskedOfTheHAUserOnlyWhenTheConfigurationHasAPair(t *testing.T) {
	inPair := func() (config.Config, bool) { return config.Config{HA: &config.HA{NodeID: 1}}, true }
	alone := func() (config.Config, bool) { return config.Config{}, true }
	var gotUID int
	var gotPath string
	ask := func(_ context.Context, path string, uid int) error { gotPath, gotUID = path, uid; return nil }
	uid := func(string) (int, error) { return 4242, nil }

	if f := switchoverOf(inPair, "/run/x/control.sock", "", uid, ask); f != nil {
		t.Error("with no HA user there is nothing to ask")
	}
	f := switchoverOf(inPair, "/run/x/control.sock", "osbc-ha", uid, ask)
	if err := f(context.Background()); err != nil || gotUID != 4242 || gotPath != "/run/x/control.sock" {
		t.Fatalf("%v %d %q", err, gotUID, gotPath)
	}
	var refused *api.SwitchRefused
	if err := switchoverOf(alone, "/run/x/control.sock", "osbc-ha", uid, ask)(context.Background()); !errors.As(err, &refused) {
		t.Errorf("a host with no pair: %v", err)
	}
	// the refusal of the node comes through with its reason
	ask = func(context.Context, string, int) error { return &ha.SyncRefused{Reason: "the standby is not ready"} }
	if err := switchoverOf(inPair, "/run/x/control.sock", "osbc-ha", uid, ask)(context.Background()); !errors.As(err, &refused) || refused.Reason != "the standby is not ready" {
		t.Errorf("%v", err)
	}
	// a request that was not answered in time, or was turned away as busy, may still be carried out: it is not a refusal
	for _, reason := range []string{"timed out: the outcome is not known", "busy: an earlier request is still running"} {
		ask = func(context.Context, string, int) error { return &ha.SyncRefused{Reason: reason} }
		if err := switchoverOf(inPair, "/run/x/control.sock", "osbc-ha", uid, ask)(context.Background()); err == nil || errors.As(err, &refused) {
			t.Errorf("%q: %v", reason, err)
		}
	}
	// the outcome unknown of a request that was sent is not a refusal either
	ask = func(context.Context, string, int) error { return ha.ErrOutcomeUnknown }
	if err := switchoverOf(inPair, "/run/x/control.sock", "osbc-ha", uid, ask)(context.Background()); err == nil || errors.As(err, &refused) {
		t.Errorf("%v", err)
	}
	// a user that cannot be trusted is not asked
	for _, id := range []int{0, 65534} {
		bad := func(string) (int, error) { return id, nil }
		called := false
		ask = func(context.Context, string, int) error { called = true; return nil }
		if err := switchoverOf(inPair, "/run/x/control.sock", "osbc-ha", bad, ask)(context.Background()); err == nil || called {
			t.Errorf("uid %d: %v %v", id, err, called)
		}
	}
}
