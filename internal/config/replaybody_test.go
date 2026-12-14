// SPDX-License-Identifier: AGPL-3.0-only

package config

import "testing"

func TestMaxReplayBodyBounds(t *testing.T) {
	for limit, ok := range map[int]bool{0: true, MinReplayBody: true, 16000: true, MaxReplayBody: true, -1: false, MinReplayBody - 1: false, MaxReplayBody + 1: false} {
		c := valid()
		c.Trunks[0].MaxReplayBody = limit
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("%d: %v", limit, err)
		}
	}
}
