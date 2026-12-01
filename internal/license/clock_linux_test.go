// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package license

import (
	"errors"
	"testing"
	"time"
)

func TestParseUptimeReadsTheKernelsFiles(t *testing.T) {
	id, up, err := parseUptime("0b1f0c9e-1111-2222-3333-444455556666\n", "351735.47 1043912.32\n")
	if err != nil || id != "0b1f0c9e-1111-2222-3333-444455556666" || up != 351735470*time.Millisecond {
		t.Errorf("%q %v %v", id, up, err)
	}
	for name, c := range map[string][2]string{
		"no boot id": {"", "1.0 1.0"}, "no uptime": {"abc", ""}, "not a number": {"abc", "x y"}, "negative": {"abc", "-1 0"},
		"huge": {"abc", "1e30 1"}, "a long id": {string(make([]byte, 100)), "1 1"},
	} {
		if _, _, err := parseUptime(c[0], c[1]); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestTheKernelsSyncBitsAreRead(t *testing.T) {
	for name, c := range map[string]struct {
		state  int
		err    error
		status int32
		want   bool
	}{
		"synchronised":       {0, nil, 0x2001, true},
		"unsync bit set":     {0, nil, 0x0040, false},
		"error state":        {5, nil, 0, false},
		"the call failed":    {-1, errors.New("EPERM"), 0, false},
		"negative state":     {-1, nil, 0, false},
		"leap second insert": {1, nil, 0x0001, true},
	} {
		if got := syncedFrom(c.state, c.err, c.status); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestTheRealKernelAnswersWithoutPrivilege(t *testing.T) {
	if id, up, err := DefaultUptime(); err != nil || id == "" || up <= 0 {
		t.Errorf("%q %v %v", id, up, err)
	}
	_ = DefaultSynced() // true or false, but it does not fail or block
}
