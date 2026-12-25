// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// relayPID is the process of the media relay, "" when there is none.
func (s *sbc) relayPID() string {
	s.t.Helper()
	out, _ := s.exec("sh", "-c", `for d in /proc/[0-9]*; do if grep -q '^rtpengine' "$d/comm" 2>/dev/null && ! grep -q '^State:.Z' "$d/status"; then echo "${d#/proc/}"; fi; done`)
	return strings.TrimSpace(out)
}

// An SDP the relay would write out as more than one string of its protocol can hold ended the relay, and the audio of every call with it. Wherever such a
// description comes from, it is refused, the relay goes on as the same process, and the audio of another call still crosses.
func TestAnSDPTooLargeForTheRelayIsRefusedAndOtherCallsKeepTheirAudio(t *testing.T) {
	for _, c := range []struct{ probe, want string }{
		{"invite:secure", "trunk=none caller=488"},
		{"invite:lf", "trunk=none caller=488"},
		{"invite:bare", "trunk=none caller=488"},
		{"invite:repeat", "trunk=none caller=488"},
		{"invite-tcp:secure", "trunk=none caller=488"},
		{"invite-tcp:repeat", "trunk=none caller=488"},
		{"invite-multi:secure", "trunk=none caller=488"},
		{"answer:secure", "caller=200 answer=0/0"},
		{"answer:repeat", "caller=200 answer=0/0"},
		{"answer-tcp:secure", "caller=200 answer=0/0"},
		{"reinvite:secure", "caller=488"},
		{"reinvite-tcp:repeat", "caller=488"},
		{"trunk-reinvite:secure", "trunk=488"},
		{"update:secure", "caller=488"},
		{"prack:secure", "caller=488"},
		{"ack:secure", "trunk="},
	} {
		t.Run(c.probe, func(t *testing.T) {
			s := startSBC(t, nil)
			before := s.relayPID()
			if before == "" {
				t.Fatal("the relay does not run")
			}
			if got, want := s.probe("sdplimit:"+c.probe), c.want+" first_call_audio=true"; got != want {
				t.Errorf("want %q, got %q", want, got)
			}
			if after := s.relayPID(); after != before {
				t.Errorf("the relay was process %s, and is now %q", before, after)
			}
			if got := s.stat("sdp_too_large"); got != 1 {
				t.Errorf("sdp_too_large = %d, want 1", got)
			}
		})
	}
}

// The relay's answer to the end of a call must fit in a datagram. A trunk chooses the tag of its answer, and who sends the audio the number of RTP sources: a tag
// that is too long is not carried, and the answers name no sources.
func TestWhatTheRelayAnswersDoesNotGrowWithTagsAndSources(t *testing.T) {
	s := startSBC(t, nil)
	if got, want := s.probe("sdplimit:longtag:n1"), "caller= first_call_audio=true"; got != want {
		t.Errorf("want %q, got %q", want, got)
	}
	if got := s.stat("reply_tag_too_long"); got < 1 {
		t.Errorf("reply_tag_too_long = %d", got)
	}
	s = startSBC(t, nil)
	if got := s.probe("sdplimit:sources:n1"); got != "lists=0" {
		t.Errorf("the relay's answer names RTP sources: %s", got)
	}
}

// The control: descriptions within the limits are carried as ever.
func TestAnSDPWithinTheLimitsIsCarried(t *testing.T) {
	s := startSBC(t, nil)
	if got, want := s.probe("sdplimit:invite:n10"), "trunk=10/10 caller=200 answer=10/10 first_call_audio=true"; got != want {
		t.Errorf("want %q, got %q", want, got)
	}
}

// An emergency call is not refused for sections beyond the limit: the first ones are carried, and the caller is told that the others are declined.
func TestAnEmergencyCallWithTooManySectionsIsCarriedWithTheFirst(t *testing.T) {
	emergency := func(cfg *config.Config) { cfg.Emergency = &config.Emergency{Numbers: []string{"911"}} }
	s := startSBCConfig(t, emergency, nil)
	before := s.relayPID()
	if got, want := s.probe("sdplimit:invite-911:n14"), "trunk=10/10 caller=200 answer=10/14 first_call_audio=true"; got != want {
		t.Errorf("want %q, got %q", want, got)
	}
	if after := s.relayPID(); after != before {
		t.Errorf("the relay was process %s, and is now %q", before, after)
	}
	if got := s.stat("sdp_cut_emergency"); got != 1 {
		t.Errorf("sdp_cut_emergency = %d, want 1", got)
	}
}

// The answer to an emergency call that the relay could not be given is made to fit, not refused: the caller's ACK reaches the trunk, and nobody ends the call.
func TestAnEmergencyCallWithAnAnswerTooLargeIsNotEnded(t *testing.T) {
	emergency := func(cfg *config.Config) { cfg.Emergency = &config.Emergency{Numbers: []string{"911"}} }
	for _, kind := range []string{"secure", "repeat"} {
		t.Run(kind, func(t *testing.T) {
			s := startSBCConfig(t, emergency, nil)
			before := s.relayPID()
			if got, want := s.probe("sdplimit:answer-911:"+kind), "caller=200 answer=1/1 ack=true bye=false first_call_audio=true"; got != want {
				t.Errorf("want %q, got %q", want, got)
			}
			if after := s.relayPID(); after != before {
				t.Errorf("the relay was process %s, and is now %q", before, after)
			}
			if got := s.stat("sdp_cut_emergency"); got != 1 {
				t.Errorf("sdp_cut_emergency = %d, want 1", got)
			}
		})
	}
}

// The free guarantee, without an emergency section: a call to 911 is cut like any emergency call, and one that cannot be carried is counted as one.
func TestA911CallWithoutTheEmergencySectionIsCutAndCountedAsOne(t *testing.T) {
	s := startSBC(t, nil)
	if got, want := s.probe("sdplimit:invite-911:n14"), "trunk=10/10 caller=200 answer=10/14 first_call_audio=true"; got != want {
		t.Errorf("want %q, got %q", want, got)
	}
	if got := s.stat("sdp_cut_emergency"); got != 1 {
		t.Errorf("sdp_cut_emergency = %d, want 1", got)
	}
	s = startSBC(t, nil)
	if got, want := s.probe("sdplimit:invite-911:secure"), "trunk=none caller=488 first_call_audio=true"; got != want {
		t.Errorf("want %q, got %q", want, got)
	}
	if got, other := s.stat("sdp_too_large_emergency"), s.stat("sdp_too_large"); got != 1 || other != 0 {
		t.Errorf("sdp_too_large_emergency = %d, sdp_too_large = %d, want 1 and 0", got, other)
	}
}

// An offer close to the limit, and an answer far larger than it: the call is not ended.
func TestA911OfferNearTheLimitTakesAMuchLargerAnswer(t *testing.T) {
	emergency := func(cfg *config.Config) { cfg.Emergency = &config.Emergency{Numbers: []string{"911"}} }
	s := startSBCConfig(t, emergency, nil)
	before := s.relayPID()
	if got, want := s.probe("sdplimit:answer-911-near:n1"), "caller=200 answer=1/2 ack=true bye=false first_call_audio=true"; got != want {
		t.Errorf("want %q, got %q", want, got)
	}
	if after := s.relayPID(); after != before {
		t.Errorf("the relay was process %s, and is now %q", before, after)
	}
}

// What a 200 holds is an offer when the request it replies to had none, whatever the call's first INVITE had: it is cut like any offer.
func TestA911ReOfferInAReplyIsCutAsAnOffer(t *testing.T) {
	s := startSBC(t, nil)
	if got, want := s.probe("sdplimit:reoffer-911:n14"), "trunk=200 offer=10/10 first_call_audio=true"; got != want {
		t.Errorf("want %q, got %q", want, got)
	}
}
