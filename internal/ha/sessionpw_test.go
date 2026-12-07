// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"strings"
	"testing"
)

func TestTheSessionDatabasePasswordIsTheSameOnBothNodesAndOnlyTheirs(t *testing.T) {
	k1 := bytes.Repeat([]byte{1, 2, 3, 4}, 8)
	k2 := bytes.Repeat([]byte{4, 3, 2, 1}, 8)
	a, err := SessionPassword(k1)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := SessionPassword(k1)
	c, _ := SessionPassword(k2)
	if a != b || a == c {
		t.Fatalf("the same key must give the same password and another key another: %q %q %q", a, b, c)
	}
	if len(a) != 64 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("not 64 hex characters: %q", a)
	}
	// it is not the key, nor the key of the replication or of the heartbeats
	if strings.Contains(a, string(k1)) || a == string(syncSubkey(k1)) {
		t.Fatal("the password is a key in use elsewhere")
	}
}

func TestNoSessionDatabasePasswordFromABadKey(t *testing.T) {
	for name, k := range map[string][]byte{"short": []byte("abc"), "zeros": make([]byte, KeySize), "repeated": bytes.Repeat([]byte{7}, KeySize), "nil": nil} {
		if p, err := SessionPassword(k); err == nil || p != "" {
			t.Errorf("%s: %q %v", name, p, err)
		}
	}
}
