// SPDX-License-Identifier: AGPL-3.0-only

package applyspool

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

type snmpHelper struct {
	fakeApplier
	snmp []config.Config
	fail error
}

func (h *snmpHelper) ApplySNMP(c config.Config) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.snmp = append(h.snmp, c)
	return h.fail
}

// The agent alone is another operation than an apply: the helper never falls back to applying the configuration.
func TestTheAgentAloneGoesThroughTheSpool(t *testing.T) {
	dir := newSpool(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := &snmpHelper{}
	runHelper(ctx, t, dir, h)
	c := &Client{Dir: dir, Timeout: 10 * time.Second, Poll: 5 * time.Millisecond}
	if err := c.ApplySNMP(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	if len(h.snmp) != 1 || h.snmp[0].Listen.UDPPort != 5060 || len(h.got) != 0 {
		t.Errorf("%d for the agent, %d applies", len(h.snmp), len(h.got))
	}
	h.fail = errors.New("the unit failed")
	h.mu.Unlock()
	if err := c.ApplySNMP(cfg(5060)); err == nil || !strings.Contains(err.Error(), "the unit failed") {
		t.Errorf("%v", err)
	}
}

func TestAHelperWithoutTheAgentRefusesAndAppliesNothing(t *testing.T) {
	dir := newSpool(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &fakeApplier{}
	runHelper(ctx, t, dir, f)
	c := &Client{Dir: dir, Timeout: 10 * time.Second, Poll: 5 * time.Millisecond}
	if err := c.ApplySNMP(cfg(5060)); err == nil || f.n() != 0 {
		t.Errorf("%v, %d applies", err, f.n())
	}
}

func TestARequestForTheAgentThatIsNotOneIsRefused(t *testing.T) {
	id := strings.Repeat("a", 32)
	for name, body := range map[string]string{
		"no configuration": `{"id":"` + id + `","op":"snmp"}`,
		"a tag":            `{"id":"` + id + `","op":"snmp","tag":"` + id + `","config":{}}`,
		"not valid":        `{"id":"` + id + `","op":"snmp","config":{"surprise":1}}`,
	} {
		dir := newSpool(t)
		if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		h := &snmpHelper{}
		if _, err := Handle(dir, h, os.Geteuid()); err == nil || len(h.snmp)+len(h.got) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}
