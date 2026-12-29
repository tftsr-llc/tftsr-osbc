// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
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
	if how == "TERM" { // somebody asked for it: what "drain" notes (its wait is not of interest here)
		_, _ = s.exec("touch", "/run/osbc-calls/asked")
	}
	down := s.probe("end-kamailio:" + how)
	if strings.HasPrefix(down, "FAIL") {
		s.t.Fatalf("ending kamailio (%s): %s", how, down)
	}
	ctlPipes.Delete(s.name) // the one there is ends with the service it talked to
	s.keepcalls("ended")
	s.launchKamailio()
	up := s.probe("await-sbc")
	if strings.HasPrefix(up, "FAIL") {
		s.t.Fatalf("starting kamailio again: %s", up)
	}
	s.keepcalls("confirm")
	s.t.Logf("%s: %s, %s", how, down, up)
}

// startShippedSBC is startSBCConfig with a relay that keeps an ended session as long as the shipped one does.
func startShippedSBC(t *testing.T, cfg func(*config.Config), dockerArgs ...string) *sbc {
	t.Helper()
	s := newSBCWith(t, dockerArgs...)
	s.deleteDelay = 5
	s.boot(cfg, nil, nil)
	return s
}

// noCores keeps a crash from leaving a core of a gigabyte.
func (s *sbc) noCores() {
	_, _ = s.exec("sh", "-c", `for d in /proc/[0-9]*; do [ "$(cat $d/comm)" = kamailio ] && prlimit --pid ${d#/proc/} --core=0; done; true`)
}

func (s *sbc) restored() (r keepcalls.Result) {
	s.t.Helper()
	js, _ := s.exec("cat", "/run/kamailio/osbc-calls.json")
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		s.t.Fatalf("%v: %s", err, js)
	}
	return r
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
				s := startShippedSBC(t, func(c *config.Config) {
					c.CDR = &config.CDR{}
					if cfg != nil {
						cfg(c)
					}
				})
				result := s.probeAsyncFor(3*time.Minute, "keep")
				s.waitFor("established", 30*time.Second)
				if how == "KILL" {
					s.watchCalls()
				}
				if how == "WORKER" {
					s.noCores()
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
				wait(t, 10*time.Second, "the relay holds only the call that is up and the one that rang", func() bool { return s.probe("ng-count") == "calls=2" })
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
	s := startShippedSBC(t, nil)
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
			if got, want := result(), "third=503 911=true ended-newest=false ended-oldest=false reason=false"; got != want {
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

// The look before a change of the configuration, on the running service: a 911 call that rings on is said, the service is not told to refuse new calls, and
// nothing is done to the call.
func TestTheLookBeforeAChangeSaysThatA911CallRings(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		emergencyCfg(8, 200, "")(c)
		c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
	}, nil)
	result := s.probeAsyncFor(3*time.Minute, "keep-sos")
	s.waitFor("established", 30*time.Second)
	look := func() (int, time.Duration) {
		start := time.Now()
		// the look waits longer for a 911 call than s.exec does for a command
		out, err := run(3*time.Minute, "", nil, "docker", "exec", s.name, "sh", "-c", keepcallsCommand("guard")+" -guard /tmp/guard.json 2>&1 && cat /tmp/guard.json")
		i := strings.LastIndex(out, "{")
		var g keepcalls.Guard
		if err == nil && i >= 0 {
			err = json.Unmarshal([]byte(out[i:]), &g)
		}
		if err != nil || i < 0 {
			t.Fatalf("%v: %s", err, out)
		}
		return g.Ringing, time.Since(start)
	}
	if n, took := look(); n != 1 || took < keepcalls.UrgentWait-2*time.Second {
		t.Errorf("%d calls still ring after %v", n, took)
	}
	if got := s.kamcmd("htable.dump", "restart"); strings.Contains(got, "soon") {
		t.Errorf("new calls are refused after the look: %s", got)
	}
	s.signal("continue")
	if got := result(); got != "answered=true" {
		t.Error(got)
	}
	if n, _ := look(); n != 0 {
		t.Errorf("%d calls ring, after the only one was answered", n)
	}
}

// Who is let in while the service is about to restart: whoever marks a call as an emergency strongly, also from an address that may not, and a PSAP that calls back.
func TestWhoIsNotRefusedBeforeARestart(t *testing.T) {
	s := startSBCConfig(t, emergencyCfg(500, 500, "", "127.0.0.1"), nil)
	for v, refused := range map[string]bool{"none": true, "priority-urgent": true, "psap-callback": false, "urn": false, "number": false, "allowed-rph": false, "allowed-number": false, "allowed-priority": true} {
		s.kamcmd("htable.seti", "restart", "soon", "1")
		if got := s.probe("emerg-" + v); (busyOf(got) != "0") != refused || busyOf(got) == "?" {
			t.Errorf("%s: %s; refused should be %v", v, got, refused)
		}
	}
	if s.stat("restart_refused") == 0 {
		t.Error("the refusals are not counted")
	}
}

// A call that goes on ringing does not hold a restart up for ever, and the number of those that are cut is said.
func TestARestartDoesNotWaitForEver(t *testing.T) {
	s := startSBCConfig(t, nil, nil)
	result := s.probeAsyncFor(3*time.Minute, "keep")
	s.waitFor("established", 30*time.Second)
	start := time.Now()
	out := s.keepcalls("drain")
	if took := time.Since(start); took < 20*time.Second || took > 30*time.Second || !strings.Contains(out, "1 calls that are being set up are cut (503), 0 of them emergency calls; 9 calls are up") {
		t.Errorf("after %v: %s", took, out)
	}
	s.signal("continue")
	if got := result(); !strings.Contains(got, "ringing=told-503+cancelled") {
		t.Errorf("the call that is cut: %s", got)
	}
}

// A call that ended right before the service did is still in the copy, and the relay still lists its session. It does not come back, whatever ended the service.
func TestACallThatHasJustEndedDoesNotComeBack(t *testing.T) {
	for _, how := range []string{"TERM", "KILL"} {
		t.Run(how, func(t *testing.T) {
			s := startShippedSBC(t, nil)
			result := s.probeAsyncFor(time.Minute, "keep-ghost")
			s.waitFor("established", 30*time.Second)
			s.watchCalls()
			s.signal("continue")
			if got := result(); got != "ok" {
				t.Fatal(got)
			}
			s.restartKamailio(how)
			gone := func() bool { return s.upCalls() == 0 && s.callSlots() == 0 && s.licensedCalls() == "0" }
			if how == "TERM" {
				if !gone() {
					t.Errorf("%+v", s.restored())
				}
				return
			}
			// the relay still listed its session, so the call came back, and was ended as soon as that was over
			if r := s.restored(); r.Calls != 0 || r.Ended != 1 || r.Problem != "" {
				t.Errorf("%+v", r)
			}
			// the probe is gone and answers no BYE: the call ends when the BYEs are given up
			wait(t, 45*time.Second, "the call ends", gone)
		})
	}
}

// relayProcess is the media relay of the container: its process, which is another one after a crash.
func (s *sbc) relayProcess() string {
	s.t.Helper()
	out, err := s.exec("sh", "-c", `grep -l '^rtpengine' /proc/[0-9]*/comm`)
	if err != nil {
		s.t.Fatalf("the media relay does not run: %s", out)
	}
	return strings.TrimSpace(out)
}

// A busy relay is asked for its sessions at every restart. A question whose answer it cannot carry ends it, and with it the audio of every call.
func TestARestartLeavesABusyRelayAlone(t *testing.T) {
	const many = 4000
	s := startShippedSBC(t, nil)
	result := s.probeAsyncFor(5*time.Minute, "keep-lost")
	s.waitFor("established", 30*time.Second)
	s.keepcalls("confirm")
	s.watchCalls()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := run(2*time.Minute, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(s.dir, "ngmany"), "./test/ngmany"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := run(3*time.Minute, "", nil, "docker", "exec", s.name, "/work/ngmany", strconv.Itoa(many)); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	was := s.relayProcess()
	for _, how := range []string{"TERM", "KILL"} { // the first asks for nothing but the sessions of saved calls, the second for those of the copy, twice
		s.restartKamailio(how)
		if r := s.restored(); r.Calls != 2 || r.LeftOut+r.Ended+r.Silent != 0 || r.Problem != "" {
			t.Errorf("%s: %+v", how, r)
		}
		if now := s.relayProcess(); now != was {
			t.Fatalf("%s: the relay was %s and is %s", how, was, now)
		}
		s.watchCalls()
		time.Sleep(6 * time.Second) // a copy of this start
	}
	s.signal("continue")
	if got := result(); got != "not+not not+not" {
		t.Errorf("the calls were ended: %s", got)
	}
}

// Kamailio starts while the relay does not run yet: it takes the relay within some seconds of its start, so its own start need not wait.
func TestARelayThatComesAfterTheServiceIsUsedAtOnce(t *testing.T) {
	s := startShippedSBC(t, nil)
	s.stopRTPEngine()
	s.restartKamailio("TERM")
	if got := s.probe("routable-invite"); !strings.HasPrefix(got, "SIP/2.0 503") {
		t.Fatalf("a call without the relay: %q", got)
	}
	s.startRTPEngine()
	start := time.Now()
	wait(t, 15*time.Second, "a call with the relay", func() bool { return !strings.HasPrefix(s.probe("routable-invite"), "SIP/2.0 503") })
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("the relay was used after %v", took)
	}
}

// The relay was started again while the service was down: nobody hears anything any more, the calls come back all the same, and no BYE is sent: only a BYE and a person end a
// call. The start says how many are without audio. A relay that only does not answer says nothing of that.
func TestCallsWhoseAudioIsGoneAreNotEnded(t *testing.T) {
	for _, how := range []string{"TERM", "KILL"} {
		for _, relay := range []string{"restarted", "silent"} {
			t.Run(how+"/"+relay, func(t *testing.T) {
				s := startShippedSBC(t, nil)
				result := s.probeAsyncFor(3*time.Minute, "keep-lost")
				s.waitFor("established", 30*time.Second)
				s.keepcalls("confirm")
				s.watchCalls()
				_, _ = s.exec("touch", "/run/osbc-calls/asked")
				if down := s.probe("end-kamailio:" + how); strings.HasPrefix(down, "FAIL") {
					t.Fatal(down)
				}
				ctlPipes.Delete(s.name)
				s.keepcalls("ended")
				if relay == "restarted" {
					s.stopRTPEngine()
					s.startRTPEngine()
				} else {
					s.signalRTPEngine("STOP")
				}
				s.launchKamailio()
				if up := s.probe("await-sbc"); strings.HasPrefix(up, "FAIL") {
					t.Fatal(up)
				}
				if relay == "silent" && how == "KILL" { // the calls of the copy are in question until the relay speaks: confirm gives up, and the watch goes on asking
					if out, err := s.exec("sh", "-c", keepcallsCommand("confirm")+" 2>&1"); err == nil {
						t.Errorf("the relay did not answer, and confirm said nothing: %s", out)
					}
				} else {
					s.keepcalls("confirm")
				}
				if relay == "silent" {
					s.signalRTPEngine("CONT")
				}
				if relay == "silent" && how == "KILL" {
					wait(t, 30*time.Second, "the calls are heard", func() bool { r := s.restored(); return r.Calls == 2 && r.Silent == 0 })
				}
				s.signal("continue")
				got, r := result(), s.restored()
				silent := 0
				if relay == "restarted" {
					silent = 2
				}
				if got != "not+not not+not" || r.Calls != 2 || r.LeftOut != 0 || r.Silent != silent || r.Problem != "" {
					t.Errorf("%s; %+v", got, r)
				}
				if d, n := s.upCalls(), s.callSlots(); d != 2 || n != 2 {
					t.Errorf("%d calls up, %d slots; want 2 of each", d, n)
				}
			})
		}
	}
}

// The service crashes again and again, each time after it was up: the calls are given to it three times, then it starts without them, and says so.
func TestACrashLoopEndsTheCallsAndNotTheService(t *testing.T) {
	s := startShippedSBC(t, nil)
	_ = s.probeAsyncFor(3*time.Minute, "keep-ghost")
	s.waitFor("established", 30*time.Second)
	var got []int
	s.keepcalls("confirm") // the first start, which the tests do not confirm
	for range 4 {
		s.noCores()
		s.restartKamailio("WORKER")
		got = append(got, s.upCalls())
	}
	if r := s.restored(); fmt.Sprint(got) != "[1 1 0 0]" || s.licensedCalls() != "0" {
		t.Errorf("calls after each crash: %v; %+v", got, r)
	}
	if log, _ := s.exec("cat", "/work/keepcalls.log"); !strings.Contains(log, "has ended 3 times within 2 minutes: it starts without the calls") {
		t.Errorf("nothing was said:\n%s", log)
	}
}

// With no room left in memory for a file the service starts all the same, with its calls as long as they are there.
func TestTheServiceStartsWhenTheFolderIsFull(t *testing.T) {
	for _, how := range []string{"TERM", "KILL", "first"} {
		t.Run(how, func(t *testing.T) {
			s := startShippedSBC(t, topologyOn, "--tmpfs", "/run:size=3m")
			_ = s.probeAsyncFor(3*time.Minute, "keep-ghost")
			s.waitFor("established", 30*time.Second)
			if how == "KILL" {
				s.watchCalls()
			}
			end := how
			if how == "first" { // there is not even an empty table
				end = "KILL"
			}
			if out := s.probe("end-kamailio:" + end); strings.HasPrefix(out, "FAIL") {
				t.Fatal(out)
			}
			ctlPipes.Delete(s.name)
			if how == "first" {
				_, _ = s.exec("sh", "-c", "rm -rf /run/osbc-calls/*")
			}
			if out, _ := s.exec("sh", "-c", "dd if=/dev/zero of=/run/fill bs=4k 2>&1; df /run | tail -1"); !strings.Contains(out, "100%") {
				t.Fatalf("it is not full: %s", out)
			}
			for i := range 2 {
				s.launchKamailio()
				if up := s.probe("await-sbc"); strings.HasPrefix(up, "FAIL") {
					t.Fatalf("start %d: %s", i, up)
				}
				_, _ = s.exec("sh", "-c", keepcallsCommand("confirm"))
				ls, _ := s.exec("sh", "-c", "ls -la /run/osbc-calls; cat /work/keepcalls.log")
				t.Logf("start %d: %d calls\n%s", i, s.upCalls(), ls)
				if i == 0 {
					if out := s.probe("end-kamailio:TERM"); strings.HasPrefix(out, "FAIL") {
						t.Fatal(out)
					}
					ctlPipes.Delete(s.name)
				}
			}
			// there is room again: the next end is saved
			_, _ = s.exec("rm", "/run/fill")
			s.watchCalls()
			if ls, _ := s.exec("sh", "-c", "find /run/osbc-calls -type l"); strings.TrimSpace(ls) != "" {
				t.Errorf("still links into the image: %s", ls)
			}
		})
	}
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
		// Neither side is trusted any more: a new INVITE is refused as a stranger's, and one that would change the media of a call with 488. The calls stay,
		// and every BYE is taken.
		"the trunk has another address": {nil, func(c *config.Config) {
			c.Trunks[0].Host = "203.0.113.77"
			c.Security.AllowedSources = nil
		}, strings.NewReplacer("reuse=482", "reuse=403", "caller-reinvite=ok+ok", "caller-reinvite=no(488)+ok", "trunk-reinvite=ok+ok", "trunk-reinvite=no(488)+ok").Replace(everythingWorks)},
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
			state := func() (out []int) { // the entries of the tables of an answered call
				for _, table := range []string{"up", "age", "live", "src", "recc", "recq"} {
					out = append(out, strings.Count(s.kamcmd("htable.dump", table), "name: "))
				}
				return out
			}
			ids, start, end := look()
			if start == 0 || end <= start {
				t.Fatalf("the times are not in the listing: %d %d", start, end)
			}
			time.Sleep(5 * time.Second)
			before := state()
			s.restartKamailio(how)
			if after := state(); !slices.Equal(before, after) || after[0] != 1 {
				t.Errorf("the tables of the call (up, age, live, src, recc, recq): %v before, %v after", before, after)
			}
			// the deadline is counted again from this start, never nearer than it was: nothing ends a call by its time
			if i, st, e := look(); i[0] != ids[0] || st != start || e < end-2 {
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

// The kept answer of a call is a field of one of the tables: with db_text's own buffer of 16384 bytes a longer one keeps the whole table from loading.
func TestACallWithALongAnswerComesBack(t *testing.T) {
	for _, how := range []string{"TERM", "KILL"} {
		t.Run(how, func(t *testing.T) {
			s := startShippedSBC(t, nil)
			result := s.probeAsyncFor(2*time.Minute, "keep-big")
			s.waitFor("established", 30*time.Second)
			if how == "KILL" {
				s.watchCalls()
			}
			s.restartKamailio(how)
			if r := s.restored(); s.upCalls() != 1 || r.Calls != 1 || r.LeftOut != 0 || r.Problem != "" {
				t.Errorf("%d calls up; %+v", s.upCalls(), r)
			}
			if n := len(s.kamcmd("dlg.list")); n < 20000 {
				t.Errorf("the answer is not kept: the listing has %d bytes", n)
			}
			s.signal("continue")
			if got := result(); got != "ok" {
				t.Error(got)
			}
		})
	}
}

// The call a 911 center sends after a REFER is known by what was noted at the REFER. It arrives within a minute, which may be the minute of a restart.
func TestExpectedTransfersSurviveARestart(t *testing.T) {
	for _, how := range []string{"TERM", "KILL"} {
		t.Run(how, func(t *testing.T) {
			s := startShippedSBC(t, func(c *config.Config) { c.Trunks[0].Refer = config.ReferPass })
			const key, value = "c|g:a|n:100", "1999999999/1|-|5;."
			s.kamcmd("htable.sets", "xfer", key, value)
			if how == "KILL" {
				s.watchCalls()
				wait(t, 30*time.Second, "it is written", func() bool {
					out, _ := s.exec("cat", "/run/osbc-calls/xfer")
					return strings.Contains(out, "1999999999")
				})
			}
			s.restartKamailio(how)
			if out := s.kamcmd("htable.dump", "xfer"); !strings.Contains(out, key) || !strings.Contains(out, value) {
				t.Errorf("not there any more:\n%s", out)
			}
		})
	}
}

// With transfers on, the watch writes the expected transfers for a kill. It must not have the service write its text tables for that: the tables of the dialogs are
// among them, emptied, and written again from the module's memory they look like a clean end without calls, so the copy is not read.
func TestAKillWithTransfersOnKeepsTheCalls(t *testing.T) {
	s := startShippedSBC(t, func(c *config.Config) { c.Trunks[0].Refer = config.ReferPass })
	result := s.probeAsyncFor(2*time.Minute, "keep-ghost")
	s.waitFor("established", 30*time.Second)
	// one restart first: the dialog module has then read its tables, which is what changes its copy of them
	s.restartKamailio("TERM")
	s.kamcmd("htable.sets", "xfer", "c|g:a|n:100", "1999999999/1|-|5;.")
	s.watchCalls()
	wait(t, 30*time.Second, "the tables are written", func() bool {
		out, _ := s.exec("cat", "/run/osbc-calls/xfer")
		return strings.Contains(out, "1999999999")
	})
	out, _ := s.exec("sh", "-c", "cat /run/osbc-calls/dialog /run/osbc-calls/dialog_vars")
	t.Logf("the tables of the dialogs after the dump:\n%s", out)
	s.restartKamailio("KILL")
	if r := s.restored(); r.Calls != 1 || r.Problem != "" {
		t.Errorf("%+v", r)
	}
	if d := s.dialogStates(); len(d) != 1 {
		t.Errorf("dialogs %v", d)
	}
	s.signal("continue") // and it can still be ended
	if got := result(); got != "ok" {
		t.Error(got)
	}
}

// A call that waits for the location server has no dialog: the look before a change sees it in the script's table of those calls, and waits for it.
func TestTheLookBeforeAChangeSeesACallInItsLocationLookup(t *testing.T) {
	s := startLoST(t, 2, "none", nil)
	s.kamcmd("htable.seti", "lostq", "k", "1")
	said := make(chan error, 1)
	start := time.Now()
	go func() {
		out, err := run(time.Minute, "", nil, "docker", "exec", s.name, "sh", "-c", keepcallsCommand("guard")+" -guard /tmp/guard.json 2>&1 && cat /tmp/guard.json")
		if err == nil && !strings.Contains(out, `"ringing":0`) {
			err = fmt.Errorf("%s", out)
		}
		said <- err
	}()
	time.Sleep(6 * time.Second)
	select {
	case err := <-said:
		t.Fatalf("it did not wait: %v after %v", err, time.Since(start))
	default:
	}
	s.kamcmd("htable.seti", "lostq", "k", "3")
	if err := <-said; err != nil {
		t.Error(err)
	}
}

// The last look before the restart waits for the calls that ring, so that a 911 call that comes in that wait still refuses the change; the stop that follows a
// look which found none waits for no ordinary call again, so that nothing comes in between.
func TestTheLastLookWaitsAndTheStopFollowsAtOnce(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		emergencyCfg(8, 200, "")(c)
		c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
	}, nil)
	result := s.probeAsyncFor(4*time.Minute, "keep-settle")
	s.waitFor("established", 30*time.Second)
	type answer struct {
		g    keepcalls.Guard
		took time.Duration
		err  error
	}
	look := func() <-chan answer {
		ch := make(chan answer, 1)
		start := time.Now()
		go func() {
			var a answer
			out, err := run(3*time.Minute, "", nil, "docker", "exec", s.name, "sh", "-c", keepcallsCommand("guard")+" -settle -guard /tmp/guard.json 2>&1 && cat /tmp/guard.json")
			if i := strings.LastIndex(out, "{"); err == nil && i >= 0 {
				err = json.Unmarshal([]byte(out[i:]), &a.g)
			} else if err == nil {
				err = fmt.Errorf("%s", out)
			}
			a.err, a.took = err, time.Since(start)
			ch <- a
		}()
		return ch
	}
	first := look()
	time.Sleep(4 * time.Second)
	s.signal("sos")
	s.waitFor("sos-rings", 15*time.Second)
	a := <-first
	if a.err != nil || a.g.Ringing != 1 || a.g.Settled || a.took < keepcalls.UrgentWait {
		t.Fatalf("a 911 call that came in the wait: %+v after %v %v", a.g, a.took, a.err)
	}
	if got := s.kamcmd("htable.dump", "restart"); strings.Contains(got, "soon") {
		t.Errorf("new calls are still refused: %s", got)
	}
	s.signal("continue")
	s.waitFor("second", 30*time.Second)
	a = <-look()
	if a.err != nil || a.g.Ringing != 0 || !a.g.Settled || a.took < keepcalls.QuietWait-time.Second || a.took > keepcalls.QuietWait+10*time.Second {
		t.Fatalf("an ordinary call that rings on: %+v after %v %v", a.g, a.took, a.err)
	}
	if got := s.kamcmd("htable.dump", "restart"); !strings.Contains(got, "soon") {
		t.Errorf("new calls are let in between the look and the stop: %s", got)
	}
	start := time.Now()
	out, err := s.exec("sh", "-c", keepcallsCommand("drain")+" -guard /tmp/guard.json 2>&1")
	if took := time.Since(start); err != nil || took > 5*time.Second || !strings.Contains(out, "1 calls that are being set up are cut") {
		t.Errorf("the stop after it took %v: %s %v", took, out, err)
	}
	if got := result(); got != "first-answered=true sos-answered=true second-told-503=true" {
		t.Error(got)
	}
}
