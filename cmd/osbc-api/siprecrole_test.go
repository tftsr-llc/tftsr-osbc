// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"testing"
)

// The recording service is told each round whether the node is the standby; only a status that says "standby" says so, and a node that cannot tell says nothing
// (the service then records after its word expires, so a recording is never lost for a missing status).
func TestTheRecordingServiceIsToldWhetherTheNodeIsTheStandby(t *testing.T) {
	type call struct{ standby bool }
	for name, tc := range map[string]struct {
		enabled bool
		role    string
		rerr    error
		want    []call
	}{
		"standby":           {true, "standby", nil, []call{{true}}},
		"active":            {true, "active", nil, []call{{false}}},
		"promoting":         {true, "promoting", nil, []call{{false}}},
		"unknown":           {true, "unknown", nil, []call{{false}}},
		"status unreadable": {true, "", errors.New("old"), nil},
		"not a pair":        {false, "standby", nil, nil},
	} {
		var got []call
		pushRecordingRole(context.Background(), func() bool { return tc.enabled }, func() (string, error) { return tc.role, tc.rerr },
			func(_ context.Context, s bool) error { got = append(got, call{s}); return nil })
		if len(got) != len(tc.want) || (len(got) == 1 && got[0] != tc.want[0]) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
