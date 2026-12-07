// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// setMaintenance quiesces (or, with 0, resumes) a running SBC the way its helper will: the entry is set in the running service; the
// file of the table is what the next start reads (TestAQuiesceOutlivesARestartOfTheSignallingService).
func (s *sbc) setMaintenance(code int) {
	s.t.Helper()
	args := []string{"htable.delete", "maint", "code"}
	if code != 0 {
		args = []string{"htable.sets", "maint", "code", "s:" + strconv.Itoa(code)}
	}
	if out := s.kamcmd(args...); strings.Contains(out, "error") {
		s.t.Fatalf("kamcmd %v:\n%s", args, out)
	}
}

func withEmergency(c *config.Config) {
	c.Emergency = &config.Emergency{Numbers: []string{"911"}, MaxInvitePerSec: 100, MaxPerSourcePerSec: 100, TrustedFrom: "trunks_and_allowed"}
}

func TestAQuiescedSBCKeepsTheCallThatIsUpAndRefusesNewOnes(t *testing.T) {
	s := startSBCConfig(t, withEmergency, nil)
	result := s.probeAsync("quiesce-hold")
	s.waitFor("established", 20*time.Second)
	s.setMaintenance(503)
	s.signal("continue")
	got := result()
	mustContain(t, got, `options="SIP/2.0 503`, `retry="60"`, `invite="SIP/2.0 503`, `emergency="SIP/2.0 503`, "trunk=none", "bye=OK")
}

func TestTheQuiesceAnswerIsTheChosenOneAndResumeEndsIt(t *testing.T) {
	s := startSBC(t, nil)
	s.setMaintenance(486)
	for _, scenario := range []string{"options", "routable-invite"} {
		if got := s.probe(scenario); !strings.HasPrefix(got, "SIP/2.0 486 Busy Here") {
			t.Errorf("%s while quiesced with 486: %q", scenario, got)
		}
	}
	s.setMaintenance(0)
	if got := s.probe("normal-call"); got != "OK" {
		t.Errorf("a call after resume: %q", got)
	}
}

func TestAQuiesceOutlivesARestartOfTheSignallingService(t *testing.T) {
	s := startSBC(t, func(f Files) {
		tbl, err := MaintenanceTable(480)
		if err != nil {
			t.Fatal(err)
		}
		f["maint.dbtext"] = tbl
	})
	if got := s.probe("routable-invite"); !strings.HasPrefix(got, "SIP/2.0 480") {
		t.Errorf("a service that started with the table: %q", got)
	}
}

func TestAQuiesceDoesNotRefuseTheRetransmissionOfACallAlreadyAdmitted(t *testing.T) {
	s := startSBC(t, nil)
	s.signalRTPEngine("STOP")
	result := s.probeAsync("quiesce-retransmit")
	s.waitFor("sent", 20*time.Second)
	s.setMaintenance(503)
	s.signal("continue")
	s.waitFor("resent", 20*time.Second)
	s.signalRTPEngine("CONT")
	mustContain(t, result(), `refused=""`, "trunk=INVITE")
}

// The status an operator is shown is read from the running service (internal/sigstatus), and the helper confirms a quiesce with it.
func TestTheRunningQuiesceIsReadBackFromTheService(t *testing.T) {
	s := startSBC(t, nil)
	running := func() int {
		code, err := sigstatus.RunningMaintenance(func(_ string, args ...string) ([]byte, error) {
			return []byte(s.kamcmd(args[2:]...)), nil // without -s: the harness names its own socket
		})
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	for _, code := range []int{0, 503, 486, 0} {
		if code == 0 {
			s.kamcmd("htable.delete", "maint", "code") // "not found" when there is none
		} else {
			s.setMaintenance(code)
		}
		if got := running(); got != code {
			t.Errorf("set %d, read %d", code, got)
		}
	}
}
