// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

// keepcalls runs osbc-keepcalls in the container as the unit does.
func (s *sbc) keepcalls(what string) string {
	s.t.Helper()
	out, err := s.exec("sh", "-c", keepcallsCommand(what)+" 2>&1")
	if err != nil {
		s.t.Fatalf("osbc-keepcalls %s: %v\n%s", what, err, out)
	}
	return out
}

// watchCalls starts the copy of the calls and waits for one that is newer than the calls.
func (s *sbc) watchCalls() {
	s.t.Helper()
	if out, err := run(30*time.Second, "", nil, "docker", "exec", "-d", s.name, "sh", "-c", keepcallsCommand("watch")+" >>/work/keepcalls.log 2>&1"); err != nil {
		s.t.Fatalf("%v\n%s", err, out)
	}
	wait(s.t, 20*time.Second, "the copy of the calls", func() bool {
		_, err := s.exec("test", "-e", "/run/osbc-calls/copy")
		return err == nil
	})
}

// restartKamailio ends the signalling service (how: see endKamailio of the probe) and starts it again, on the files that are in /work by then, as its unit does.
func (s *sbc) restartKamailio(how string) {
	s.t.Helper()
	down := s.probe("end-kamailio:" + how)
	if strings.HasPrefix(down, "FAIL") {
		s.t.Fatalf("ending kamailio (%s): %s", how, down)
	}
	ctlPipes.Delete(s.name) // the one there is ends with the service it talked to
	s.launchKamailio()
	up := s.probe("await-sbc")
	if strings.HasPrefix(up, "FAIL") {
		s.t.Fatalf("starting kamailio again: %s", up)
	}
	s.keepcalls("confirm")
	s.t.Logf("%s: %s, %s", how, down, up)
}

// upCalls is the dialogs that have not ended (the module keeps an ended one, state 5, for some minutes).
func (s *sbc) upCalls() (n int) {
	for _, st := range s.dialogStates() {
		if st != "5" {
			n++
		}
	}
	return n
}

func (s *sbc) licensedCalls() string {
	return strings.TrimSpace(s.kamcmd("dlg.profile_get_size", "licensed"))
}

// everythingWorks is what the probe's "keep" says when every call that was up goes on. The ringing one is lost: its transaction is gone.
const everythingWorks = "ringing=lost caller-bye=ok trunk-bye=ok caller-reinvite=ok+ok trunk-reinvite=ok+ok update=ok+ok info=ok+ok hold=ok reuse=482 after-reuse=ok"

// Nine calls are up and one rings. The service ends (as at a commit, by a fault of one process, or killed) and starts again: every call that was up goes on for both
// sides, is counted once, and has its record; a new INVITE with the Call-ID of one of them is refused.
func TestCallsSurviveARestart(t *testing.T) {
	for _, how := range []string{"TERM", "WORKER", "KILL"} {
		for name, cfg := range map[string]func(*config.Config){"plain": nil, "topology": topologyOn} {
			t.Run(how+"/"+name, func(t *testing.T) {
				s := startSBCConfig(t, func(c *config.Config) {
					c.CDR = &config.CDR{}
					if cfg != nil {
						cfg(c)
					}
				}, nil)
				result := s.probeAsyncFor(3*time.Minute, "keep")
				s.waitFor("established", 30*time.Second)
				if how == "KILL" {
					s.watchCalls()
				}
				if how == "WORKER" { // no core of a gigabyte
					_, _ = s.exec("sh", "-c", `for d in /proc/[0-9]*; do [ "$(cat $d/comm)" = kamailio ] && prlimit --pid ${d#/proc/} --core=0; done; true`)
				}
				time.Sleep(2 * time.Second) // the records tell the time of the answer from that of the restart
				restarted := time.Now().Unix()
				s.restartKamailio(how)
				if d, n, l := s.dialogStates(), s.callSlots(), s.licensedCalls(); len(d) != 9 || n != 9 || l != "9" {
					t.Errorf("dialogs %v, %d slots, %s counted; want 9 of each", d, n, l)
				}
				s.signal("continue")
				if got := result(); got != everythingWorks {
					t.Errorf("after the restart:\n%s\nwant\n%s", got, everythingWorks)
				}
				// the ringing call's session is left to osbc-reaper; the other is the call that is still up
				if got := s.probe("ng-count"); got != "calls=2" {
					t.Errorf("the relay holds %s, want the call that is up and the one that rang", got)
				}
				if d, n, l := s.upCalls(), s.callSlots(), s.licensedCalls(); d != 1 || n != 1 || l != "1" {
					t.Errorf("after the calls ended: %d dialogs, %d slots, %s counted; want 1 of each", d, n, l)
				}
				records := 0
				for i := range 16 {
					for _, l := range strings.Split(s.kamcmd("htable.dump", fmt.Sprintf("cdrq%x", i)), "\n") {
						if _, v, ok := strings.Cut(l, "value: v1 "); ok {
							f := strings.Fields(v)
							var answered int64
							if _, err := fmt.Sscan(f[3], &answered); err != nil {
								continue // a refusal
							}
							records++
							if answered == 0 || answered >= restarted {
								t.Errorf("a record has the wrong time of the answer (%d, the restart was at %d): %s", answered, restarted, v)
							}
						}
					}
				}
				if records != 8 {
					t.Errorf("%d records of calls that were answered, want 8", records)
				}
				if left, _ := s.exec("sh", "-c", "cat /run/osbc-calls/dialog* /run/osbc-calls/calls /run/osbc-calls/topo 2>/dev/null | grep -c probe"); strings.TrimSpace(left) != "0" {
					t.Errorf("the data of the calls is still in the folder: %s lines", left)
				}
			})
		}
	}
}

// Two restarts one after the other: the calls are saved from what was brought back.
func TestCallsSurviveSeveralRestarts(t *testing.T) {
	s := startSBCConfig(t, nil, nil)
	result := s.probeAsyncFor(3*time.Minute, "keep")
	s.waitFor("established", 30*time.Second)
	s.watchCalls()
	for _, how := range []string{"TERM", "TERM"} {
		s.restartKamailio(how)
	}
	time.Sleep(6 * time.Second) // one more copy
	s.restartKamailio("KILL")
	s.restartKamailio("TERM")
	s.signal("continue")
	if got := result(); got != everythingWorks {
		t.Errorf("after the restarts:\n%s\nwant\n%s", got, everythingWorks)
	}
}

// A caller on TCP or TLS loses its connection with the service. Its own BYE comes on a new one; the trunk's reaches it at its Contact when it listens there. When it
// does not, the trunk gets an error, and the call ends all the same.
func TestCallsOfACallerOnAConnectionSurviveARestart(t *testing.T) {
	for scenario, want := range map[string]string{
		"keep-tcp":      "caller-bye=ok trunk-bye-answer=200 caller-told=true",
		"keep-tls":      "caller-bye=ok trunk-bye-answer=200 caller-told=true",
		"keep-tcp-deaf": "caller-bye=ok trunk-bye-answer=477 caller-told=false",
	} {
		t.Run(scenario, func(t *testing.T) {
			cfg, prep := func(*config.Config) {}, func(string, string) {}
			if scenario == "keep-tls" {
				prep = prepPKI(t)
				cfg = func(c *config.Config) {
					trunks, routes := c.Trunks, c.Routes
					trunkConfig("pbx.test")(c)
					c.Trunks, c.Routes = append(c.Trunks, trunks...), routes
				}
			}
			s := startSBCPrepared(t, cfg, nil, prep)
			result := s.probeAsyncFor(3*time.Minute, scenario)
			s.waitFor("established", 30*time.Second)
			s.restartKamailio("TERM")
			s.signal("continue")
			if got := result(); got != want {
				t.Errorf("%s, want %s", got, want)
			}
			if d, n := s.upCalls(), s.callSlots(); d != 0 || n != 0 {
				t.Errorf("a call hangs: %d dialogs, %d slots", d, n)
			}
			if got := s.probe("ng-count"); got != "calls=0" {
				t.Errorf("the relay still holds %s", got)
			}
		})
	}
}

// A call to a TLS trunk goes on after a restart: the BYE opens a new connection with the trunk's own profile.
func TestACallToATLSTrunkSurvivesARestart(t *testing.T) {
	s := startSBCPrepared(t, mediaConfig("required"), nil, prepPKI(t))
	result := s.probeAsyncFor(3*time.Minute, "tls-media:rtp:srtp:-:restart")
	s.waitFor("established", 30*time.Second)
	s.restartKamailio("TERM")
	s.signal("continue")
	mustContain(t, result(), "bye_to_trunk=true")
}

// The calls to a capped trunk still count after a restart, and an emergency call may still end the newest regular one.
func TestTheCapOfATrunkHoldsAfterARestart(t *testing.T) {
	for _, how := range []string{"TERM", "KILL"} {
		t.Run(how, func(t *testing.T) {
			s := startSBCConfig(t, func(c *config.Config) {
				preemptConfig(c)
				c.Trunks[0].MaxCalls = 2
			}, nil)
			result := s.probeAsyncFor(3*time.Minute, "keep-cap")
			s.waitFor("established", 30*time.Second)
			if how == "KILL" {
				s.watchCalls()
			}
			s.restartKamailio(how)
			if got := strings.TrimSpace(s.kamcmd("dlg.profile_get_size", "cap_1")); got != "2" {
				t.Errorf("the trunk counts %s calls, want 2", got)
			}
			s.signal("continue")
			if got, want := result(), "third=503 911=true ended-newest=true ended-oldest=false reason=true"; got != want {
				t.Errorf("%s, want %s", got, want)
			}
		})
	}
}

// Before a planned restart the service waits for the calls that are being set up: a call to 911 longer than others. An ordinary call that comes late in the wait is
// refused, one to 911 never.
func TestARestartWaitsForCallsThatAreBeingSetUp(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		emergencyCfg(8, 200, "")(c)
		c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
	}, nil)
	result := s.probeAsyncFor(3*time.Minute, "keep-wait")
	s.waitFor("established", 30*time.Second)
	said := make(chan string, 1)
	start := time.Now()
	go func() {
		out, err := s.exec("sh", "-c", keepcallsCommand("drain")+" 2>&1")
		said <- fmt.Sprint(out, err)
	}()
	time.Sleep(12 * time.Second)
	s.signal("continue")
	got, drained := result(), <-said
	took := time.Since(start)
	if want := "late=503 911-at-trunk=true kwring-answered=true kwsos-answered=true"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
	if !strings.Contains(drained, "no call is being set up; 2 calls are up") || took < 25*time.Second || took > 45*time.Second {
		t.Errorf("after %v: %s", took, drained)
	}
	s.restartKamailio("TERM")
	if d := s.dialogStates(); len(d) != 2 {
		t.Errorf("dialogs %v, want both calls", d)
	}
}

// A call that goes on ringing does not hold a restart up for ever, and the number of those that are cut is said.
func TestARestartDoesNotWaitForEver(t *testing.T) {
	s := startSBCConfig(t, nil, nil)
	_ = s.probeAsyncFor(3*time.Minute, "keep")
	s.waitFor("established", 30*time.Second)
	start := time.Now()
	out := s.keepcalls("drain")
	if took := time.Since(start); took < 20*time.Second || took > 30*time.Second || !strings.Contains(out, "1 calls that are being set up are cut, 0 of them emergency calls; 9 calls are up") {
		t.Errorf("after %v: %s", took, out)
	}
	s.signal("continue")
}

// Whatever is in the folder of the calls, the service starts.
func TestTheServiceStartsOnDamagedState(t *testing.T) {
	s := startSBCConfig(t, topologyOn, nil)
	for name, damage := range map[string]string{
		"garbage":      `head -c 100000 /dev/urandom > dialog; head -c 100000 /dev/urandom > dialog_vars; echo x > calls; echo y > version`,
		"half a table": `head -c 700 dialog > d; mv d dialog; echo '{"h_entry":1' > copy`,
		"empty":        `for f in *; do : > $f; done`,
		"folders":      `rm -rf dialog copy; mkdir dialog copy`,
		"nothing":      `rm -rf *`,
	} {
		if out := s.probe("end-kamailio:KILL"); strings.HasPrefix(out, "FAIL") {
			t.Fatal(out)
		}
		if out, err := s.exec("sh", "-c", "cd /run/osbc-calls && "+damage); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		s.launchKamailio()
		if up := s.probe("await-sbc"); strings.HasPrefix(up, "FAIL") {
			t.Errorf("%s: %s", name, up)
		}
		s.keepcalls("confirm")
	}
}

// The way back of a commit the service does not start on: the calls are still there for the script it had before.
func TestTheCallsSurviveACommitTheServiceDoesNotStartOn(t *testing.T) {
	s := startSBCConfig(t, nil, nil)
	result := s.probeAsyncFor(3*time.Minute, "keep")
	s.waitFor("established", 30*time.Second)
	if out := s.probe("end-kamailio:TERM"); strings.HasPrefix(out, "FAIL") {
		t.Fatal(out)
	}
	script := filepath.Join(s.dir, "kamailio.cfg")
	good, err := os.ReadFile(script) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, append(good, "\nthis is no script\n"...), 0o644); err != nil { //nolint:gosec // fixture read by a container
		t.Fatal(err)
	}
	for range 4 { // systemd tries again
		s.keepcalls("restore")
	}
	if err := os.WriteFile(script, good, 0o644); err != nil { //nolint:gosec // fixture read by a container
		t.Fatal(err)
	}
	s.launchKamailio()
	s.probe("await-sbc")
	s.keepcalls("confirm")
	s.signal("continue")
	if got := result(); got != everythingWorks {
		t.Errorf("after the way back:\n%s\nwant\n%s", got, everythingWorks)
	}
}

// The commit itself: the calls that are up go on under the new configuration. What a change does to them is what cfgstore.ImpactOf says before it.
func TestCallsGoOnUnderANewConfiguration(t *testing.T) {
	for name, tc := range map[string]struct {
		from, to func(*config.Config)
		want     string
	}{
		"another route": {nil, func(c *config.Config) {
			c.Routes = append(c.Routes, config.Route{Name: "uk", Prefix: "44", Trunk: "carrier-a"})
		}, everythingWorks},
		"a limit on the trunk":  {nil, func(c *config.Config) { c.Trunks[0].MaxCalls = 20 }, everythingWorks},
		"topology hiding goes":  {topologyOn, nil, everythingWorks},
		"topology hiding comes": {nil, topologyOn, everythingWorks},
		"another name":          {nil, func(c *config.Config) { c.Trunks[0].Name, c.Routes[0].Trunk = "carrier-b", "carrier-b" }, everythingWorks},
		// a new INVITE of what is now a stranger is refused as such
		"the trunk is gone": {nil, func(c *config.Config) {
			c.Trunks[0].Host = "203.0.113.77"
			c.Security.AllowedSources = nil
		}, strings.Replace(everythingWorks, "reuse=482", "reuse=403", 1)},
		"another port": {nil, func(c *config.Config) { c.Listen.TCPPort = 5066 }, everythingWorks},
	} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, tc.from, nil)
			result := s.probeAsyncFor(3*time.Minute, "keep")
			s.waitFor("established", 30*time.Second)
			s.install(tc.to, nil)
			s.restartKamailio("TERM")
			if n := s.callSlots(); n != 9 {
				t.Errorf("%d slots, want 9", n)
			}
			s.signal("continue")
			if got := result(); got != tc.want {
				t.Errorf("under the new configuration:\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

var dialogTimes = regexp.MustCompile(`(?m)^\s*(start_ts|timeout): (\d+)`)

// A call that is brought back is as old as it is: its longest time does not begin again, and a call that a rule records is still listed for the recording service.
func TestACallThatIsBroughtBackKeepsItsAgeAndItsRecording(t *testing.T) {
	for _, how := range []string{"TERM", "KILL"} {
		t.Run(how, func(t *testing.T) {
			s := newSBC(t)
			ent := nenaLicense()
			ent.Features = append(ent.Features, license.FeatureSIPREC)
			s.ent = &ent
			s.boot(recordConfig(true, true), nil, nil)
			result := s.probeAsyncFor(2*time.Minute, "hold-call")
			s.waitFor("established", 20*time.Second)
			s.watchCalls()
			look := func() (ids []siprec.Pending, start, end int64) {
				var err error
				if ids, err = siprec.PendingCalls(s.rpc); err != nil || len(ids) != 1 {
					t.Fatalf("listed for the recording: %v %v", ids, err)
				}
				for _, m := range dialogTimes.FindAllStringSubmatch(s.kamcmd("dlg.list"), -1) {
					at := map[string]*int64{"start_ts": &start, "timeout": &end}[m[1]]
					if _, err := fmt.Sscan(m[2], at); err != nil {
						t.Fatal(err)
					}
				}
				return ids, start, end
			}
			ids, start, end := look()
			if start == 0 || end <= start {
				t.Fatalf("the times are not in the listing: %d %d", start, end)
			}
			time.Sleep(5 * time.Second)
			s.restartKamailio(how)
			// the module keeps the end in ticks of its own clock: a second or two of rounding
			if i, st, e := look(); i[0] != ids[0] || st != start || e < end-2 || e > end+2 {
				t.Errorf("before: %v %d %d\nafter:  %v %d %d", ids, start, end, i, st, e)
			}
			s.signal("continue")
			if got := result(); got != "OK" {
				t.Fatal(got)
			}
			wait(t, 10*time.Second, "the call leaves the list", func() bool { ids, _ := siprec.PendingCalls(s.rpc); return len(ids) == 0 })
		})
	}
}
