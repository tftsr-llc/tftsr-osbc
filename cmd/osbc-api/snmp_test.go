// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestTheTrunksForTheAgent(t *testing.T) {
	c := config.Config{Trunks: []config.Trunk{{Name: "one", Host: "192.0.2.1", Port: 5060, Transport: "udp", MaxCalls: 5},
		{Name: "two", Host: "SBC.example.com", Port: 5061, Transport: "tls", Alternates: []config.Alternate{{Host: "2001:db8::1", Port: 5061}}}}}
	got := snmpTrunksOf(func() (config.Config, bool) { return c, true })()
	want := []api.SNMPTrunk{{Name: "one", Capped: true}, {Name: "two", TLS: true, Addresses: []string{"sip:" + config.CanonicalHost("SBC.example.com") + ":5061;transport=tls", "sip:[2001:db8::1]:5061;transport=tls"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	if snmpTrunksOf(func() (config.Config, bool) { return c, false })() != nil {
		t.Error("no configuration, and trunks")
	}
}

// The file is there while the agent is configured, and a failure is said once.
func TestTheStateIsWrittenOnlyWhileTheAgentIsConfigured(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var on atomic.Bool
	var calls, said atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		publishSNMP(ctx, path, time.Millisecond, func() (config.Config, bool) {
			if on.Load() {
				return config.Config{SNMP: &config.SNMP{}}, true
			}
			return config.Config{}, true
		}, func(string) error { calls.Add(1); return errors.New("full") }, func(error) { said.Add(1) })
	}()
	wait := func(what string, ok func() bool) {
		t.Helper()
		for range 1000 {
			if ok() {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		t.Error(what)
	}
	wait("the file stays", func() bool { _, err := os.Stat(path); return errors.Is(err, os.ErrNotExist) })
	if calls.Load() != 0 {
		t.Error("the state is written and nobody reads it")
	}
	on.Store(true)
	wait("the state is not written", func() bool { return calls.Load() > 3 })
	cancel()
	<-done
	if said.Load() != 1 {
		t.Errorf("the failure is said %d times", said.Load())
	}
}
