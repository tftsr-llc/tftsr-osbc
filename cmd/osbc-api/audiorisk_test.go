// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func TestARelayRestartCountsTheSessionsWithoutACallRecord(t *testing.T) {
	sig := filepath.Join(t.TempDir(), "status.json")
	now := time.Now().UTC()
	b, err := json.Marshal(sigstatus.Status{Version: 1, Time: now, Kamailio: sigstatus.Service{Present: true, Active: true, State: "active"}, Dialogs: &sigstatus.DialogsInfo{Time: now}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sig, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, role := config.Config{}, "active"
	running := func() (config.Config, bool) { return cfg, true }
	read := func() (ha.NodeStatus, error) { return ha.NodeStatus{Role: role}, nil }
	asked := 0
	left := func() relay.Leftovers { asked++; return relay.Leftovers{Sessions: 1, Emergency: 1} }

	if l := audioAtRiskOf(running, read, sig, left)(); l.Phrase() != relay.ConfirmReleaseEmergency || l.Calls != 1 || asked != 1 {
		t.Errorf("%+v %d", l, asked)
	}
	if l := audioAtRiskOf(running, read, sig, nil)(); !l.None() {
		t.Errorf("a host with no maintenance helper: %+v", l)
	}
	cfg.HA, role = &config.HA{}, "standby"
	if l := audioAtRiskOf(running, read, sig, left)(); !l.None() || asked != 1 {
		t.Errorf("the standby: %+v %d", l, asked)
	}
}
