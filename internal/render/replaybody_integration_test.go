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
