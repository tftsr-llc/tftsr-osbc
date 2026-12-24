// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Two services on one host (kamailio@NAME) must not take each other's names out of one file, and a name of an instance never leaves the directory.
func TestEachInstanceHasItsOwnFile(t *testing.T) {
	for instance, want := range map[string]string{"": "/var/lib/osbc-dns/addresses.json", "two": "/var/lib/osbc-dns/instance-two/addresses.json",
		"../../etc": "/var/lib/osbc-dns/instance-etc/addresses.json", "..": "/var/lib/osbc-dns/instance-../addresses.json"} {
		if got := statePath(instance); got != want {
			t.Errorf("%q: %s", instance, got)
		}
	}
}

func TestAWrongCallEndsAtOnce(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "osbc-dns.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want int
	}{{nil, 2}, {[]string{"run"}, 2}, {[]string{"look", bad}, 2}, {[]string{"run", bad}, 1}, {[]string{"run", bad + ".none"}, 1}} {
		if got := run(c.args); got != c.want {
			t.Errorf("%v: %d, want %d", c.args, got, c.want)
		}
	}
}

func TestTheAddressesOfTheHostAreKnown(t *testing.T) {
	if got := own(); !slices.Contains(got, netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("%v", got)
	}
}
