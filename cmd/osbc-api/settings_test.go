// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

func TestNoCommitIsLetInUntilTheRoleHasMovedForNewSettings(t *testing.T) {
	held := false
	while := func(_ config.Config, f func()) bool { held = true; f(); held = false; return true }
	moved := time.Now().Add(300 * time.Millisecond)
	role := func() (string, error) {
		if !held {
			t.Error("not held")
		}
		if time.Now().After(moved) {
			return "standby", nil
		}
		return "active", nil
	}
	tell := settingsTeller(while, role, func(context.Context, string) (bool, error) { return false, nil })
	start := time.Now()
	if done, err := tell(context.Background(), config.Config{}, "x"); done || err != nil || time.Now().Before(moved) || time.Since(start) > 5*time.Second {
		t.Errorf("%v %v after %s", done, err, time.Since(start))
	}
	// a refusal and "it runs on them" are answers: nothing is waited for
	for _, a := range []struct {
		done bool
		err  error
	}{{true, nil}, {false, &ha.SyncRefused{Reason: "the standby is not ready"}}} {
		tell := settingsTeller(while, func() (string, error) { t.Error("waited"); return "standby", nil }, func(context.Context, string) (bool, error) { return a.done, a.err })
		if done, err := tell(context.Background(), config.Config{}, "x"); done != a.done || !errors.Is(err, a.err) {
			t.Errorf("%v %v", done, err)
		}
	}
	tell = settingsTeller(func(config.Config, func()) bool { return false }, role, func(context.Context, string) (bool, error) { t.Error("asked"); return true, nil })
	if done, err := tell(context.Background(), config.Config{}, "x"); done || err == nil {
		t.Errorf("%v %v", done, err)
	}
}
