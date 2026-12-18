// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"strings"
	"testing"
)

func TestTheTopologyKeyIsTheSameOnBothNodesAndNotTheSessionPassword(t *testing.T) {
	p1, _ := SessionPassword(bytes.Repeat([]byte{1, 2, 3, 4}, 8))
	p2, _ := SessionPassword(bytes.Repeat([]byte{4, 3, 2, 1}, 8))
	a, err := TopologyKey(p1)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := TopologyKey(p1)
	c, _ := TopologyKey(p2)
	if a != b || a == c {
		t.Fatalf("the same password must give the same key and another password another: %q %q %q", a, b, c)
	}
	if len(a) != 64 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("not 64 hex characters: %q", a)
	}
	if a == p1 || strings.Contains(a, p1) {
		t.Fatal("the topology key is the session password")
	}
}

func TestNoTopologyKeyFromABadSessionPassword(t *testing.T) {
	for name, p := range map[string]string{"empty": "", "short": "abcd", "not hex": strings.Repeat("z", 64), "long": strings.Repeat("a", 65), "upper": strings.Repeat("A", 64)} {
		if k, err := TopologyKey(p); err == nil || k != "" {
			t.Errorf("%s: %q %v", name, k, err)
		}
	}
}
