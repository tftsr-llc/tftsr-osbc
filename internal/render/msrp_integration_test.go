// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// MSRP calls through the real signalling script and the real relay, in one container (docs/MSRP.md): the caller and the trunk are siprobe (test/siprobe/msrp.go).

// msrpSBC boots the SBC with the relay's section (and the flag on the first trunk when flagged), and the relay from this tree beside it unless relay is false.
func msrpSBC(t *testing.T, flagged, relay bool, post ...func(Files)) *sbc {
	t.Helper()
	return msrpSBCWith(t, relay, func(c *config.Config) { c.Trunks[0].MSRP = flagged }, post...)
}

// msrpSBCWith is msrpSBC with the rest of the configuration changed by change.
func msrpSBCWith(t *testing.T, relay bool, change func(*config.Config), post ...func(Files)) *sbc {
	t.Helper()
	s := startSBCConfig(t, func(c *config.Config) {
		c.Emergency = &config.Emergency{Numbers: []string{"911", "933"}}
		c.MSRP = &config.MSRP{}
		change(c)
	}, func(f Files) {
		for _, p := range post {
			p(f)
		}
	})
	if !relay {
		return s
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(s.dir, "osbc-msrp"), "./cmd/osbc-msrp"); err != nil {
		t.Fatalf("building the relay: %v\n%s", err, out)
	}
	s.detach("", "/work/osbc-msrp run -config /work/"+MSRPConfigFile)
	s.waitPort("127.0.0.1", 8097)
	return s
}

// textDeclined checks the count of the calls carried without their text.
func (s *sbc) textDeclined(want int) {
	s.t.Helper()
	if n := s.stat("text_declined"); n != want {
		s.t.Errorf("text_declined is %d, want %d", n, want)
	}
}

// relaySessions is how many sessions the relay holds.
func (s *sbc) relaySessions() int {
	s.t.Helper()
	out, err := s.exec("curl", "-s", "-m", "3", "http://127.0.0.1:8097/v1/stats")
	if err != nil {
		s.t.Fatalf("stats: %v\n%s", err, out)
	}
	var st struct {
		Sessions int `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		s.t.Fatalf("stats %q: %v", out, err)
	}
	return st.Sessions
}

// settles waits for what the end of a call frees: the relay's sessions and the call slots.
func (s *sbc) settles(sessions int) {
	s.t.Helper()
	var n, slots int
	for end := time.Now().Add(8 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		n, slots = s.relaySessions(), s.callSlots()
		if n == sessions && slots == 0 {
			return
		}
		if time.Now().After(end) {
			s.t.Fatalf("the relay holds %d sessions (want %d) and %d call slots (want 0)", n, sessions, slots)
		}
	}
}

func TestAnMSRPCallCrossesTheSBCAndEndsWithTheCall(t *testing.T) {
	s := msrpSBC(t, true, true)
	if got := s.probe("msrp-call"); got != "OK" {
		t.Fatal(got)
	}
	s.settles(0)
}

func TestAnMSRPOfferToATrunkWithoutTheFlagIsRefused(t *testing.T) {
	s := msrpSBC(t, false, true)
	got := s.probe("msrp-status")
	if !strings.Contains(got, `status="SIP/2.0 488`) || !strings.Contains(got, "trunk=none") {
		t.Fatal(got)
	}
	s.settles(0)
}

// Text that cannot be set up never costs the audio: the call is made and the text stream declined, with the relay up or down, the trunk flagged or not, and
// without an msrp section at all.
func TestAudioWithAnMSRPStreamGoesAheadWithTheStreamDeclined(t *testing.T) {
	for name, make := range map[string]func(*testing.T) *sbc{
		"a trunk that does not take MSRP": func(t *testing.T) *sbc { return msrpSBC(t, false, true) },
		"the relay down":                  func(t *testing.T) *sbc { return msrpSBC(t, false, false) },
		"the relay down, a flagged trunk": func(t *testing.T) *sbc { return msrpSBC(t, true, false) },
		"no msrp section": func(t *testing.T) *sbc {
			return startSBCConfig(t, func(c *config.Config) { c.Emergency = &config.Emergency{Numbers: []string{"911", "933"}} }, func(Files) {})
		},
	} {
		for _, scenario := range []string{"msrp-mixed", "msrp-mixed-multipart"} {
			t.Run(name+" "+scenario, func(t *testing.T) {
				s := make(t)
				if got := s.probe(scenario); got != "OK" {
					t.Fatal(got)
				}
				s.textDeclined(1) // once for the call, holds and all
			})
		}
	}
}

// To a trunk that takes MSRP, the text of a call with audio crosses the relay beside the audio, and the session ends with the call.
func TestTheTextOfAnAudioCallCrossesTheRelay(t *testing.T) {
	s := msrpSBC(t, true, true)
	if got := s.probe("msrp-mixed-relayed"); got != "OK" {
		t.Fatal(got)
	}
	s.settles(0)
	s.textDeclined(1) // the changed stream at the end
}

// A call that moves to another destination takes a text session of its own there, or none, as the destination takes MSRP.
func TestTheTextOfAMovedCallIsSetUpForItsNewTrunk(t *testing.T) {
	// only the destination that answers counts: text it carries is not lost, whatever the one before could do
	for scenario, tc := range map[string]struct {
		flagged  []string
		declined int
	}{
		"msrp-moved":           {[]string{"one", "two"}, 0},
		"msrp-moved-from-text": {[]string{"one"}, 1},
		"msrp-moved-to-text":   {[]string{"two"}, 0},
	} {
		flagged, declined := tc.flagged, tc.declined
		t.Run(scenario, func(t *testing.T) {
			s := msrpSBCWith(t, true, destinationList(func(c *config.Config) {
				for _, n := range flagged {
					trunkNamed(c, n).MSRP = true
				}
			}))
			if got := s.probe(scenario); got != "OK" {
				t.Fatal(got)
			}
			s.settles(0)
			s.textDeclined(declined)
		})
	}
}

// A relay that answers nothing holds up one call's text for as long as a query may take; the calls that follow do not ask it.
func TestAHungRelayHoldsUpOneCallAndNotTheNext(t *testing.T) {
	s := msrpSBC(t, true, true)
	if out, err := s.exec("sh", "-c", `for p in /proc/[0-9]*; do [ "$(cat $p/comm)" = osbc-msrp ] && kill -STOP "${p#/proc/}" && exit 0; done; exit 1`); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := s.probe("msrp-hung")
	var first, second int
	if _, err := fmt.Sscanf(got, "first=%d second=%d", &first, &second); err != nil {
		t.Fatal(got)
	}
	if first < 700 || first > 2000 || second > 400 {
		t.Errorf("the first call took %d ms, the second %d ms", first, second)
	}
	s.textDeclined(0) // neither call was answered: none was carried without its text
}

// A relay that stops answering after it took the offer holds up the answer for one query, and nothing after it.
func TestARelayThatHangsAfterTheOfferCostsOneWait(t *testing.T) {
	s := msrpSBC(t, true, true)
	got := s.probe("msrp-hung-answer")
	var answer, bye int
	if _, err := fmt.Sscanf(got, "answer=%d bye=%d", &answer, &bye); err != nil {
		t.Fatal(got)
	}
	if answer > 1200 || bye > 400 {
		t.Errorf("the answer took %d ms, the BYE %d ms", answer, bye)
	}
	s.textDeclined(1)
}

// An early answer under one tag and a final one with another stream: the text ends, and the trunk's later offers are not refused for it.
func TestAForkedAnswerWithAnotherStreamEndsTheTextOnly(t *testing.T) {
	s := msrpSBC(t, true, true)
	if got := s.probe("msrp-forked"); got != "OK" {
		t.Fatal(got)
	}
	s.textDeclined(1)
}

// A stream the caller never offered is not text lost; one the trunk offers to a call that offered nothing (a late offer) is.
func TestOnlyTextThatWasOfferedCountsAsLost(t *testing.T) {
	for scenario, want := range map[string]int{"msrp-unasked-text": 0, "msrp-late-text": 1} {
		t.Run(scenario, func(t *testing.T) {
			s := msrpSBC(t, false, false)
			if got := s.probe(scenario); got != "OK" {
				t.Fatal(got)
			}
			s.textDeclined(want)
		})
	}
}

// What an early answer had and the final one had not is forgotten.
func TestAStreamOfAnEarlyAnswerOnlyLeavesNoPlaceBehind(t *testing.T) {
	if got := msrpSBC(t, false, false).probe("msrp-early-text"); got != "OK" {
		t.Fatal(got)
	}
}

func TestAnMSRPOfferIsRefusedWhenTheRelayIsDown(t *testing.T) {
	s := msrpSBC(t, true, false)
	got := s.probe("msrp-status")
	if !strings.Contains(got, `status="SIP/2.0 503`) || !strings.Contains(got, "trunk=none") {
		t.Fatal(got)
	}
	if n := s.callSlots(); n != 0 {
		t.Errorf("%d call slots held", n)
	}
}

func TestAnAnswerTheRelayRefusesEndsTheCallWithNoMediaToTheCaller(t *testing.T) {
	s := msrpSBC(t, true, true)
	if got := s.probe("msrp-bad-answer"); got != "empty=true bye-trunk=true bye-caller=true" {
		t.Fatal(got)
	}
	s.settles(0)
}

func TestACancelledMSRPCallEndsTheRelaysSession(t *testing.T) {
	s := msrpSBC(t, true, true)
	if got := s.probe("msrp-cancel"); !strings.Contains(got, "487") {
		t.Fatal(got)
	}
	s.settles(0)
}

func TestAnMSRPCallTakesNoOtherDescriptionLater(t *testing.T) {
	s := msrpSBC(t, true, true)
	got := s.probe("msrp-reinvite")
	if strings.Count(got, `"SIP/2.0 488`) != 2 || strings.Contains(got, "reached=true") {
		t.Fatal(got)
	}
}

// The mutation tests: a script that does one thing less must fail the probe that looks for it.

func TestProbeDetectsAnMSRPSessionThatIsNeverEnded(t *testing.T) {
	s := msrpSBC(t, true, true, func(f Files) { weakenAll(t, f, "route(MSRP_END);", "$var(mx) = 0;") })
	// the probe watches the caller's connection close with the call, and the relay's count shows it too
	if got := s.probe("msrp-call"); got == "OK" && s.relaySessions() == 0 {
		t.Fatal("the session ended without the script saying so")
	}
}

func TestProbeDetectsATrunkWithoutTheFlagTakingMSRP(t *testing.T) {
	s := msrpSBC(t, false, true, func(f Files) { weaken(t, f, "$var(msrpok) == 1 && ", "") })
	s.probe("msrp-status")
	// what refuses the call of an unflagged trunk is the flag: without it the script goes to the relay (which refuses an offer with no trunk addresses)
	if !strings.Contains(s.read("kamailio.log"), "MSRP offer from") {
		t.Fatal("the script did not go to the relay: the flag is not what keeps the call from it")
	}
}

func TestProbeDetectsAnMSRPDialogTakingAnotherDescription(t *testing.T) {
	s := msrpSBC(t, true, true, func(f Files) {
		weaken(t, f, `$dlg_var(msrp) == "1" && $var(sdp) == 1 && has_totag() && is_method("INVITE|UPDATE|PRACK|ACK")`, "0 == 1")
	})
	got := s.probe("msrp-reinvite")
	if strings.Count(got, `"SIP/2.0 488`) == 2 && !strings.Contains(got, "reached=true") {
		t.Fatalf("the refusal of a later description is held by something else: %s", got)
	}
}

func TestProbeDetectsAnAnswerThatIsNotGivenToTheRelay(t *testing.T) {
	s := msrpSBC(t, true, true, func(f Files) { weaken(t, f, "route(MSRP_ANSWER);", "$var(mx) = 0;") })
	if got := s.probe("msrp-call"); got == "OK" {
		t.Fatal("without the relay's answer the caller still got a description it could use")
	}
}
