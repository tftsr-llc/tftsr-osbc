// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A branch of a parallel rule that sends its first reply about when another answers the call is still sent a CANCEL: otherwise its telephone rings on. The moments
// that matter are met only by chance, so a worker is made to stand still in them. The patched tm module (packaging/kamailio) is what these tests are about.

// holdFirstAnswer makes a worker stand still for a twentieth of a second right after it has sent a 2xx of an INVITE (and after it has received one), so that the
// answer is with the caller while tm has not yet cancelled the other branches. siptrace is loaded for its event route alone, which runs after a packet is sent;
// nothing is stored or sent on.
func holdFirstAnswer(t *testing.T, f Files) {
	t.Helper()
	loadCfgutils(t, f)
	weaken(t, f, `loadmodule "tmx.so"`, `loadmodule "tmx.so"
loadmodule "siptrace.so"
modparam("siptrace", "trace_mode", 1)
modparam("siptrace", "trace_on", 1)
modparam("siptrace", "trace_to_database", 0)`)
	f["kamailio.cfg"] += `
event_route[siptrace:msg] {
	if (is_reply() && $rs == 200 && $rm == "INVITE") {
		xlog("L_INFO", "TEST holding the worker of an answer\\n");
		usleep("50000");
	}
	drop;
}
`
}

// holdFirstProvisional makes the worker that handles a provisional reply stand still in the reply route of its branch, where tm holds the lock of the call and has
// not yet noted the reply: the answer of the winner arrives in that time.
func holdFirstProvisional(t *testing.T, f Files) {
	t.Helper()
	loadCfgutils(t, f)
	weaken(t, f, "onreply_route[MEDIA_REPLY] {\n", `onreply_route[MEDIA_REPLY] {
	if (status =~ "^18" && $rm == "INVITE") {
		xlog("L_INFO", "TEST holding the worker of a first reply\\n");
		usleep("50000");
	}
`)
}

// loadCfgutils loads the module that has usleep; a module cannot be loaded twice.
func loadCfgutils(t *testing.T, f Files) {
	t.Helper()
	if !strings.Contains(f["kamailio.cfg"], `loadmodule "cfgutils.so"`) {
		weaken(t, f, `loadmodule "tmx.so"`, "loadmodule \"tmx.so\"\nloadmodule \"cfgutils.so\"")
	}
}

func TestABranchThatFirstRepliesAsTheCallIsAnsweredIsCancelled(t *testing.T) {
	for _, c := range []struct {
		name, answers, want, held string
		hold                      func(*testing.T, Files)
	}{
		{"ringing after the answer", "ok,late,late", "seen=one,two,three answered=true anchored=true ended=true cancelled=two,three", "TEST holding the worker of an answer", holdFirstAnswer},
		{"media after the answer", "ok,late183,late183", "seen=one,two,three answered=true anchored=true ended=true cancelled=two,three", "TEST holding the worker of an answer", holdFirstAnswer},
		{"ringing as the answer arrives", "ok,ring,silent", "seen=one,two,three answered=true anchored=true ended=true cancelled=two", "TEST holding the worker of a first reply", holdFirstProvisional},
		{"media as the answer arrives", "ok,media183,silent", "seen=one,two,three answered=true anchored=true ended=true cancelled=two", "TEST holding the worker of a first reply", holdFirstProvisional},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSBC(t)
			s.noLabCapture = true // the capture feed loads siptrace with its own settings
			s.boot(forking(), func(f Files) { c.hold(t, f) }, nil)
			for range 3 {
				if got := s.probe("fork:" + c.answers); got != c.want {
					t.Errorf("got %q, want %q", got, c.want)
				}
			}
			log, err := os.ReadFile(filepath.Join(s.dir, "kamailio.log")) //nolint:gosec // path built from a directory this test created
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(log), c.held) {
				t.Error("no worker was held: the test did not look at the moment it is about")
			}
		})
	}
}
