// SPDX-License-Identifier: AGPL-3.0-only

package hostdns

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func addrsOf(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// Another program reads what the resolver of the signalling service knows: the addresses a name's calls are taken from now, for as long as that lasts.
func TestCachedGivesTheTrustedAddressesOfTheState(t *testing.T) {
	w := newWorld(t)
	w.c.Trust = []string{"C.example"}
	w.dns["C.example 4"] = "answered 198.18.0.1"
	for range 62 {
		w.pass(60)
		w.runner().Run(context.Background())
	}
	path := filepath.Join(w.dir, "sub", "addresses.json")
	ask := func(after int64, own ...string) []netip.Addr {
		c := w.clock
		c.Uptime, c.Wall = c.Uptime+after, c.Wall+after
		got, err := Cached(c, []string{"c.example", "none.example"}, addrsOf(own...), path, path+".none")
		if err != nil {
			t.Fatal(err)
		}
		return got["c.example"]
	}
	if got := ask(23 * 3600); !slices.Equal(got, addrsOf("198.18.0.1")) {
		t.Errorf("%v", got)
	}
	if got := ask(25 * 3600); len(got) != 0 {
		t.Errorf("after the trust: %v", got)
	}
	if got := ask(0, "198.18.0.1"); len(got) != 0 {
		t.Errorf("an address of the SBC itself: %v", got)
	}
}

// The file is written by an unprivileged program and read by root: a link, a pipe or a file without end is not read.
func TestCachedRefusesWhatIsNoPlainFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte(`{"version":1,"names":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, maxStateFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, big, dir, pipe(t, dir)} {
		if _, err := Cached(Clock{"a", 1, 1}, []string{"c.example"}, nil, p); err == nil {
			t.Errorf("%s was read", p)
		}
	}
}
