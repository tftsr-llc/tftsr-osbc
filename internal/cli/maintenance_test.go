// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

type helper struct {
	released []string
	ended    []string
	rec      maint.Record
	forced   int
}

func (h *helper) Quiesce(code int) error {
	h.rec = maint.Record{Code: code, Since: time.Now()}
	return nil
}
func (h *helper) Resume() error          { h.rec = maint.Record{}; return nil }
func (h *helper) Force() error           { h.forced++; return nil }
func (h *helper) EndSource(string) error { return nil }

func (h *helper) EndCall(id string) error {
	h.ended = append(h.ended, id)
	return nil
}

// The owner's requirement: the quiesce, its answer code and the cancel are there on the command line.
func TestAnAdministratorQuiescesFromTheCommandLine(t *testing.T) {
	h := &helper{}
	e := newEnvWith(t, func(d *api.Deps) {
		d.Maintenance = &api.Maintenance{Helper: h, Record: func() (maint.Record, error) { return h.rec, nil }}
	})
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	run(t, s, "api maintenance status")
	if !strings.Contains(out.String(), "in-service") {
		t.Fatalf("%s", out)
	}
	out.Reset()
	run(t, s, `api maintenance quiesce {"code":486}`)
	if h.rec.Code != 486 || !strings.Contains(out.String(), "quiescing") {
		t.Fatalf("%d %s", h.rec.Code, out)
	}
	fails(t, s, `api maintenance force {"confirm":"yes"}`, "END ALL CALLS")
	run(t, s, `api maintenance force {"confirm":"END ALL CALLS"}`)
	if h.forced != 1 {
		t.Fatalf("forced %d times", h.forced)
	}
	run(t, s, "api maintenance cancel")
	if h.rec.Code != 0 {
		t.Fatalf("%d", h.rec.Code)
	}
	run(t, s, "api maintenance quiesce {}")
	if h.rec.Code != 503 {
		t.Errorf("the default: %d", h.rec.Code)
	}
	// it refuses 911 calls: at a terminal it asks first
	run(t, s, "api maintenance cancel")
	s.Interactive = true
	s.In = bufio.NewReader(strings.NewReader("no\n"))
	fails(t, s, "api maintenance quiesce {}", "cancelled")
	if h.rec.Code != 0 {
		t.Errorf("quiesced without a yes: %d", h.rec.Code)
	}
}

func (h *helper) ReleaseSession(id, confirm, seen string) (time.Time, error) {
	h.released = append(h.released, id+" "+confirm+" "+seen)
	return time.Now().Add(-5 * time.Second), nil
}

func (h *helper) Leftovers() (relay.Leftovers, error) { return relay.Leftovers{}, nil }
