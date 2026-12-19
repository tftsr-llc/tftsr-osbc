// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func codecRig(t *testing.T, allowed ...string) *sbc {
	return startSBCPrepared(t, func(c *config.Config) { c.Trunks[0].AllowedCodecs = allowed }, nil, nil)
}

// A trunk with allowed_codecs is offered the audio codecs of the list and no others; what the trunk answers goes back to the caller.
func TestATrunkIsOfferedOnlyTheAllowedAudioCodecs(t *testing.T) {
	s := codecRig(t, "PCMU", "pcma")
	got := s.probe("codec-call:PCMU,PCMA,G729,opus,telephone-event:PCMA,telephone-event")
	for _, want := range []string{"trunk_offer=[audio=PCMU,PCMA,telephone-event]", "caller_answer=[audio=PCMA,telephone-event]", "status=200"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// Video and text are not audio codecs of the list: they cross as they are.
func TestVideoAndTextCrossATrunkThatHasAnAllowedCodecList(t *testing.T) {
	s := codecRig(t, "PCMU")
	got := s.probe("codec-call:PCMU,G729,telephone-event,video,text:PCMU,telephone-event,video,text")
	for _, want := range []string{"trunk_offer=[audio=PCMU,telephone-event video=H264 text=t140]", "caller_answer=[audio=PCMU,telephone-event video=H264 text=t140]", "status=200"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// A call whose audio has no allowed codec is refused before the trunk is asked: 488, and the trunk sees no INVITE.
func TestACallWithNoAllowedAudioCodecIsRefusedAndNeverReachesTheTrunk(t *testing.T) {
	s := codecRig(t, "PCMU", "PCMA")
	got := s.probe("codec-call:G729,opus,telephone-event:PCMU")
	if !strings.Contains(got, "trunk=none") || !strings.Contains(got, "status=488") {
		t.Errorf("got %q", got)
	}
}

// Without the list nothing is taken out: the control of the tests above.
func TestATrunkWithNoCodecListIsOfferedWhatTheCallerOffered(t *testing.T) {
	s := codecRig(t)
	got := s.probe("codec-call:PCMU,PCMA,G729,opus,telephone-event:G729")
	for _, want := range []string{"trunk_offer=[audio=PCMU,PCMA,G729,opus,telephone-event]", "caller_answer=[audio=G729]", "status=200"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}
