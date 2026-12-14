// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// An answer up to the limit is relayed and, when sent again, replayed with its media and parts. Over the trunk's limit it is refused and counted.
func TestARetransmittedLargeAnswerKeepsItsMedia(t *testing.T) {
	for _, c := range []struct {
		name, probe string
		limit       int
		want        string
		refused     int
	}{
		{"12 kB by default", "large-answer-12000", 0, "media=3 bare=0 leaked=false ended=false", 0},
		{"30 kB by default", "large-answer-30000", 0, "media=3 bare=0 leaked=false ended=false", 0},
		{"over the trunk's limit", "large-answer-12000", 8192, "media=0 bare=3 leaked=false ended=true", 1},
		{"within the trunk's limit", "large-answer-12000", 16000, "media=3 bare=0 leaked=false ended=false", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := startSBCConfig(t, func(cfg *config.Config) { cfg.Trunks[0].MaxReplayBody = c.limit }, nil)
			if got := s.probe(c.probe); got != c.want {
				t.Errorf("want %q, got %q", c.want, got)
			}
			if got := s.stat("replay_too_large"); got != c.refused {
				t.Errorf("replay_too_large = %d, want %d", got, c.refused)
			}
		})
	}
}

// The limit refuses a call's first answer only: an established call keeps its media, and a second answer does not end the call the first one made.
func TestALargeLaterAnswerDoesNotHarmTheCall(t *testing.T) {
	for _, c := range []struct{ probe, want string }{
		{"large-reanswer", "media=true ended=false"},
		{"large-fork-answer", "again=true ended=false"},
	} {
		t.Run(c.probe, func(t *testing.T) {
			s := startSBCConfig(t, func(cfg *config.Config) { cfg.Trunks[0].MaxReplayBody = config.MinReplayBody }, nil)
			if got := s.probe(c.probe); got != c.want {
				t.Errorf("want %q, got %q", c.want, got)
			}
		})
	}
}

// A refused answer of an emergency call is counted apart, where the emergency alarm reads it.
func TestARefusedLargeAnswerOfAnEmergencyCallIsCountedAsOne(t *testing.T) {
	s := startSBCConfig(t, func(cfg *config.Config) {
		cfg.Trunks[0].MaxReplayBody = config.MinReplayBody
		cfg.Emergency = &config.Emergency{Numbers: []string{"911"}}
	}, nil)
	if got := s.probe("large-emergency-answer"); got != "media=false" {
		t.Fatalf("got %q", got)
	}
	if e, o := s.stat("replay_too_large_emergency"), s.stat("replay_too_large"); e != 1 || o != 0 {
		t.Errorf("replay_too_large_emergency = %d, replay_too_large = %d", e, o)
	}
}
