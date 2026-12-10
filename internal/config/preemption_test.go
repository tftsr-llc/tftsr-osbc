// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPreemptionNeedsACapAndTheEmergencyClass(t *testing.T) {
	c := valid()
	c.Trunks[0].Preemption = true
	if err := c.Validate(); err == nil {
		t.Error("preemption was accepted without max_calls and the emergency class")
	}
	c.Emergency = &Emergency{Numbers: []string{"911"}}
	if err := c.Validate(); err == nil {
		t.Error("preemption was accepted without max_calls")
	}
	c.Trunks[0].MaxCalls = 10
	if err := c.Validate(); err != nil {
		t.Errorf("preemption with a cap and the emergency class: %v", err)
	}
	c.Emergency = nil
	if err := c.Validate(); err == nil {
		t.Error("preemption was accepted without the emergency class")
	}
}

func TestPreemptionIsOffByDefaultAndReadFromTheDocument(t *testing.T) {
	var tr Trunk
	if err := json.Unmarshal([]byte(`{"name":"a","host":"203.0.113.5","port":5060,"transport":"udp"}`), &tr); err != nil {
		t.Fatal(err)
	}
	if tr.Preemption {
		t.Error("preemption is on by default")
	}
	if err := json.Unmarshal([]byte(`{"name":"a","preemption":true}`), &tr); err != nil || !tr.Preemption {
		t.Errorf("the key preemption is not read: %v %v", err, tr.Preemption)
	}
	out, _ := json.Marshal(Trunk{Name: "a"})
	if strings.Contains(string(out), "preemption") {
		t.Errorf("an off preemption is written out: %s", out)
	}
}
