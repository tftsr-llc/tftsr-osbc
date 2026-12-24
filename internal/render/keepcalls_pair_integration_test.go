// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// beStandby publishes the role of the node as its HA service does, for as long as the container lives.
func (s *sbc) beStandby() {
	s.t.Helper()
	loop := `mkdir -p -m 755 /run/osbc-ha; while :; do printf '{"time":"%s","conditions":[],"role":"standby","term":1}' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >/run/osbc-ha/new; chmod 644 /run/osbc-ha/new; mv /run/osbc-ha/new /run/osbc-ha/status.json; sleep 1; done`
	if out, err := run(30*time.Second, "", nil, "docker", "exec", "-d", s.name, "sh", "-c", loop); err != nil {
		s.t.Fatalf("%v\n%s", err, out)
	}
	wait(s.t, 10*time.Second, "the role", func() bool { _, err := s.exec("test", "-e", "/run/osbc-ha/status.json"); return err == nil })
}

var keptParams = regexp.MustCompile(`(?m)^modparam\("(dialog", "db_|db_text").*\n|^# osbc-keepcalls.*\n|dbmode=0;dbtable=[^;]*;`)

// releaseBefore puts a script on the node that knows nothing of kept calls, as the release before has, and starts it on it.
func (s *sbc) releaseBefore() {
	s.t.Helper()
	p := filepath.Join(s.dir, "kamailio.cfg")
	b, err := os.ReadFile(p) //nolint:gosec // a directory this test created
	if err != nil {
		s.t.Fatal(err)
	}
	old := keptParams.ReplaceAll(b, nil)
	if len(old) == len(b) || strings.Contains(string(old), "db_mode\"") {
		s.t.Fatal("the script still reads the calls that were kept")
	}
	if err := os.WriteFile(p, old, 0o600); err != nil { //nolint:gosec // the same
		s.t.Fatal(err)
	}
	if out := s.probe("end-kamailio:TERM"); strings.HasPrefix(out, "FAIL") {
		s.t.Fatal(out)
	}
	s.launchKamailio()
	if out := s.probe("await-sbc"); strings.HasPrefix(out, "FAIL") {
		s.t.Fatal(out)
	}
}

// The nodes of a pair restart: the active one alone, one after the other as a commit does it, both at the same moment, and both killed. The active node has its own
// copy, the standby gets the calls from the active one, and nothing is there twice.
func TestCallsSurviveRestartsOfAPair(t *testing.T) {
	for _, order := range []string{"active", "standby", "active,standby", "both", "killed", "active,standby of the release before"} {
		t.Run(order, func(t *testing.T) {
			a, b := startPairWith(t, func(c *config.Config) { c.Timers.RingSeconds = config.MinRingSeconds })
			b.beStandby()
			wait(t, 30*time.Second, "the nodes see each other", func() bool {
				return strings.Count(a.kamcmd("dmq.list_nodes"), "status: active") >= 2 && strings.Count(b.kamcmd("dmq.list_nodes"), "status: active") >= 2
			})
			if strings.HasSuffix(order, "before") {
				b.releaseBefore()
			}
			result := a.probeAsyncFor(3*time.Minute, "keep")
			a.waitFor("established", 30*time.Second)
			a.watchCalls()
			switch order {
			case "active":
				a.restartKamailio("TERM")
			case "standby":
				b.restartKamailio("TERM")
			case "active,standby", "active,standby of the release before":
				a.restartKamailio("TERM")
				b.restartKamailio("TERM")
			case "both", "killed":
				how := map[string]string{"both": "TERM", "killed": "KILL"}[order]
				for _, s := range []*sbc{a, b} {
					if out := s.probe("end-kamailio:" + how); strings.HasPrefix(out, "FAIL") {
						t.Fatal(out)
					}
				}
				for _, s := range []*sbc{b, a} {
					s.launchKamailio()
				}
				for _, s := range []*sbc{a, b} {
					if out := s.probe("await-sbc"); strings.HasPrefix(out, "FAIL") {
						t.Fatal(out)
					}
					s.keepcalls("confirm")
				}
			}
			time.Sleep(5 * time.Second) // the copies between the nodes
			for name, s := range map[string]*sbc{"active": a, "standby": b} {
				t.Logf("%s: dialogs %v, %d slots, %s counted", name, s.dialogStates(), s.callSlots(), s.licensedCalls())
				if n, slots := s.upCalls(), s.callSlots(); n < 9 || n > 10 || slots < 9 || slots > 10 { // the tenth is the one that rings
					t.Errorf("%s: %d dialogs, %d slots", name, n, slots)
				}
			}
			a.signal("continue")
			want := everythingWorks
			if order == "standby" {
				want = strings.Replace(want, "ringing=lost", "ringing=answered", 1)
			}
			if got := result(); got != want {
				t.Errorf("after the restart:\n%s\nwant\n%s", got, want)
			}
			time.Sleep(3 * time.Second)
			for name, s := range map[string]*sbc{"active": a, "standby": b} {
				t.Logf("%s: dialogs %v, %d slots, %s counted", name, s.dialogStates(), s.callSlots(), s.licensedCalls())
				if n, slots := s.upCalls(), s.callSlots(); n < 1 || n > 2 || slots < 1 || slots > 2 {
					t.Errorf("%s: %d dialogs, %d slots; want the call that is still up, and at most the one that rang", name, n, slots)
				}
			}
			if order != "active" {
				return
			}
			// the call that rang was cut, but the other node had a copy: it is counted until the longest time a call may ring is over, and not longer
			wait(t, 5*time.Minute, "the call that was cut is forgotten by both nodes", func() bool {
				return a.upCalls() == 1 && b.upCalls() == 1 && a.callSlots() == 1 && b.callSlots() == 1 && a.licensedCalls() == "1" && b.licensedCalls() == "1"
			})
		})
	}
}
