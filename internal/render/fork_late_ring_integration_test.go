// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// holdFirstAnswer makes a worker stand still for a twentieth of a second right after it has sent a 2xx of an INVITE (and after it has received one), so that the
// answer is with the caller while tm has not yet cancelled the other branches. A branch that says its first word in that moment (the probe's "late" trunks do
// it at once) is otherwise met only by chance. siptrace is loaded for its event route alone, which runs after a packet is sent; nothing is stored or sent on.
func holdFirstAnswer(t *testing.T, f Files) {
	t.Helper()
	if !strings.Contains(f["kamailio.cfg"], `loadmodule "cfgutils.so"`) { // for usleep; a module cannot be loaded twice
		weaken(t, f, `loadmodule "tmx.so"`, "loadmodule \"tmx.so\"\nloadmodule \"cfgutils.so\"")
	}
	weaken(t, f, `loadmodule "tmx.so"`, `loadmodule "tmx.so"
loadmodule "siptrace.so"
modparam("siptrace", "trace_mode", 1)
modparam("siptrace", "trace_on", 1)
modparam("siptrace", "trace_to_database", 0)`)
	f["kamailio.cfg"] += `
event_route[siptrace:msg] {
	if (is_reply() && $rs == 200 && $rm == "INVITE") {
		xlog("L_INFO", "TEST holding the worker of an answer\n");
		usleep("50000");
	}
	drop;
}
`
}

// A branch of a parallel rule that sends its first reply just after another has answered the call is still sent a CANCEL: otherwise its telephone rings on.
func TestABranchThatFirstRingsAsTheCallIsAnsweredIsCancelled(t *testing.T) {
	s := newSBC(t)
	s.noLabCapture = true // the capture feed loads siptrace with its own settings
	s.boot(forking(), func(f Files) { holdFirstAnswer(t, f) }, nil)
	const want = "seen=one,two,three answered=true anchored=true ended=true cancelled=two,three"
	for range 3 {
		if got := s.probe("fork:ok,late,late"); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	log, err := os.ReadFile(filepath.Join(s.dir, "kamailio.log")) //nolint:gosec // path built from a directory this test created
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "TEST holding the worker") {
		t.Error("no worker was held: the test did not look at the moment it is about")
	}
}
