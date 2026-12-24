// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"context"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

func TestAnAdministratorTakesOverFromTheCommandLine(t *testing.T) {
	calls := 0
	e := newEnvWith(t, func(d *api.Deps) { d.Takeover = func(context.Context) error { calls++; return nil } })
	e.user("alice", auth.RoleAdmin)
	s, out, _ := e.loggedIn("alice")
	fails(t, s, `api ha takeover {"confirm":"yes"}`, "THE OTHER NODE IS POWERED OFF")
	run(t, s, `api ha takeover {"confirm":"THE OTHER NODE IS POWERED OFF"}`)
	if calls != 1 || !strings.Contains(out.String(), "asked") {
		t.Fatalf("%d %s", calls, out)
	}
	s.Interactive = true // at a terminal it asks first, as for a quiesce
	s.In = bufio.NewReader(strings.NewReader("no\n"))
	fails(t, s, `api ha takeover {"confirm":"THE OTHER NODE IS POWERED OFF"}`, "cancelled")
	if calls != 1 {
		t.Error("taken over without a yes")
	}
}
