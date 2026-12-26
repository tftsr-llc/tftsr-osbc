// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"context"
	"io"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// ForcedSBC is the harness as the test of the maintenance helper needs it. That test is in the external package render_test, because
// internal/maint imports this one.
type ForcedSBC struct {
	Kamcmd  func(args ...string) string
	Probe   func(scenario string) func() string
	WaitFor func(name string, d time.Duration)
	Slots   func() int
	// ProbeFor is Probe with a longer allowance
	ProbeFor func(limit time.Duration, scenario string) func() string
	// RPC runs a command on the control socket with the product's client
	RPC binrpc.RPC
	// ToolLists says whether the shipped control tool can give the listing of the dialogs
	ToolLists func() bool
}

// StartForForce starts an SBC for it.
func StartForForce(t *testing.T) ForcedSBC { return forced(startSBC(t, nil)) }

// StartForForceWithACap is StartForForce with a trunk that caps its calls: its calls are in a dialog profile, which the details of a call name.
func StartForForceWithACap(t *testing.T) ForcedSBC {
	return forced(startSBCConfig(t, func(c *config.Config) { c.Trunks[0].MaxCalls = 10 }, nil))
}

// StartForManyCalls is StartForForce for thousands of calls: new calls are let in quickly.
func StartForManyCalls(t *testing.T) ForcedSBC {
	return forced(startSBCConfig(t, func(c *config.Config) {
		c.Security.Limits = config.Limits{TrustedInvitePerSec: 5000, GlobalInvitePerSec: 5000}
	}, nil))
}

func forced(s *sbc) ForcedSBC {
	tool := func() bool {
		out, err := s.exec("kamcmd", "dlg.briefing")
		return err == nil && !strings.Contains(out, "error")
	}
	return ForcedSBC{ToolLists: tool, Kamcmd: s.kamcmd, Probe: s.probeAsync, ProbeFor: s.probeAsyncFor, WaitFor: s.waitFor, Slots: s.callSlots, RPC: s.rpc}
}

// OrphanPair is two nodes of a pair that share their calls, as the test of the removal of orphaned calls needs them (package render_test).
type OrphanPair struct {
	ProbeA     func(scenario string) func() string
	LoseA      func() // the signalling service of the first node dies
	RPCA, RPCB binrpc.RPC
	KamcmdA    func(args ...string) string
	// WaitB waits until the second node holds what ok accepts: dialogs that have not ended, call entries, license places
	WaitB func(what string, ok func(dialogs, slots, licensed int) bool)
}

// StartOrphanPair starts the two, with 911 as an emergency number.
func StartOrphanPair(t *testing.T) OrphanPair {
	a, b := startPairWith(t, func(c *config.Config) { c.Emergency = &config.Emergency{Numbers: []string{"911"}} })
	return OrphanPair{ProbeA: a.probeAsync, LoseA: a.killKamailio, RPCA: a.rpc, RPCB: b.rpc, KamcmdA: a.kamcmd, WaitB: func(what string, ok func(int, int, int) bool) {
		t.Helper()
		wait(t, 30*time.Second, what, func() bool {
			live := 0
			for _, state := range b.dialogStates() {
				if state != "5" {
					live++
				}
			}
			return ok(live, b.callSlots(), b.profileSize("licensed"))
		})
	}}
}

// ctlPipes holds, per container, the one connection to its control socket that the test's commands go over: starting a process in the
// container for each would take longer than the command.
var ctlPipes sync.Map

type ctlPipe struct {
	mu sync.Mutex
	rw io.ReadWriter
}

// rpc runs a command on the control socket of the SBC with the product's own client, over a pipe through the container.
func (s *sbc) rpc(method string, args ...any) ([]any, error) {
	v, _ := ctlPipes.LoadOrStore(s.name, &ctlPipe{})
	p := v.(*ctlPipe)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rw == nil {
		cmd := exec.CommandContext(context.Background(), "docker", "exec", "-i", s.name, "/work/siprobe", s.ip, "ctl-pipe") //nolint:gosec // fixed arguments
		in, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		s.t.Cleanup(func() {
			_ = in.Close() // the pipe then ends in the container too
			_ = cmd.Wait()
			ctlPipes.Delete(s.name)
		})
		p.rw = struct {
			io.Reader
			io.Writer
		}{out, in}
	}
	return binrpc.Do(p.rw, method, args...)
}
