// SPDX-License-Identifier: AGPL-3.0-only

package mediafw

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/hostdns"
)

// host is a host with our table (or none), a resolver and a counter.
type host struct {
	t       *testing.T
	dir     string
	clock   hostdns.Clock
	dns     map[string]string // "NAME FAMILY" -> "answered IP...", "silent"
	config  Config
	table   bool
	packets uint64
	loads   []string
	loadErr error
}

func newHost(t *testing.T) *host {
	return &host{t: t, dir: t.TempDir(), clock: hostdns.Clock{Boot: "a", Uptime: 1000, Wall: 1_800_000_000}, table: true,
		config: Config{Names4: []string{"m.example"}, Names6: []string{"six.example"}},
		dns:    map[string]string{"m.example 4": "answered 198.18.0.2 198.18.0.1", "m.example 6": "answered 2001:db8::9", "six.example 6": "answered 2001:db8::6"}}
}

func (h *host) runner() *Runner {
	return &Runner{
		Config: h.config, Own: []netip.Addr{netip.MustParseAddr("192.0.2.11")},
		State: filepath.Join(h.dir, "state", "addresses.json"), NamesDir: filepath.Join(h.dir, "names.d"), Status: filepath.Join(h.dir, "run", "status.json"),
		Now: func() hostdns.Clock { return h.clock }, Say: func(string) {},
		Lookup: func(_ context.Context, name string, family int) hostdns.Result {
			f := strings.Fields(h.dns[name+" "+string(rune('0'+family))])
			if len(f) == 0 {
				return hostdns.Result{Verdict: hostdns.Gone}
			}
			r := hostdns.Result{Verdict: hostdns.Verdict(f[0])}
			for _, ip := range f[1:] {
				r.Addrs = append(r.Addrs, netip.MustParseAddr(ip))
			}
			return r
		},
		Nft: func(args ...string) ([]byte, error) {
			switch args[0] {
			case "list":
				if !h.table {
					return nil, errors.New("no such table")
				}
			case "-j":
				if !h.table {
					return nil, errors.New("no such table")
				}
				return []byte(`{"nftables":[{"metainfo":{}},{"counter":{"family":"inet","name":"media_dropped","table":"osbc","packets":` + itoa(h.packets) + `,"bytes":1}}]}`), nil
			case "-f":
				b, err := os.ReadFile(args[1])
				if err != nil {
					h.t.Fatal(err)
				}
				h.loads = append(h.loads, string(b))
				return nil, h.loadErr
			}
			return nil, nil
		},
	}
}

func (h *host) run(after int64) Status {
	h.clock.Uptime += after
	h.clock.Wall += after
	h.runner().Run(context.Background())
	s, err := ReadStatus(filepath.Join(h.dir, "run", "status.json"))
	if err != nil {
		h.t.Fatal(err)
	}
	return s
}

func (h *host) file() string {
	b, err := os.ReadFile(filepath.Join(h.dir, "names.d", "hosts.nft"))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

func TestEachNameHasASetOfItsFamilysAddresses(t *testing.T) {
	h := newHost(t)
	s := h.run(0)
	m, six := SetName("m.example", false), SetName("six.example", true)
	want := "add set inet osbc " + m + " { type ipv4_addr; }\nflush set inet osbc " + m + "\nadd element inet osbc " + m + " { 198.18.0.1, 198.18.0.2 }\n" +
		"add set inet osbc " + six + " { type ipv6_addr; }\nflush set inet osbc " + six + "\nadd element inet osbc " + six + " { 2001:db8::6 }\n"
	if got := h.file(); got != want {
		t.Errorf("%q", got)
	}
	if len(h.loads) != 1 || h.loads[0] != want || s.Failed != "" || len(s.Unresolved) != 0 || s.At != h.clock.Wall {
		t.Errorf("%q %+v", h.loads, s)
	}
}

// The addresses outlive an outage of DNS by 24 hours and an answer that no longer has them by one (the trust of the SIP side).
func TestAddressesLastAsLongAsSIPTrustsThem(t *testing.T) {
	h := newHost(t)
	for range 62 { // seen for more than an hour
		h.run(60)
	}
	h.dns["m.example 4"], h.dns["m.example 6"] = "silent", "silent"
	if h.run(23 * 3600); !strings.Contains(h.file(), "198.18.0.1") {
		t.Error("an outage of DNS ended the trust within a day")
	}
	s := h.run(2 * 3600)
	if strings.Contains(h.file(), "198.18.0.1") || len(s.Unresolved) != 1 || s.Unresolved[0] != "m.example" {
		t.Errorf("%q %+v", h.file(), s)
	}
}

func TestWithoutTheTableTheFileIsWrittenForTheNextLoadOfTheRules(t *testing.T) {
	h := newHost(t)
	h.table = false
	s := h.run(0)
	if len(h.loads) != 0 || !strings.Contains(h.file(), "198.18.0.1") || s.Failed != "" {
		t.Errorf("%v %+v", h.loads, s)
	}
}

func TestAFailedLoadIsSaidInTheStatus(t *testing.T) {
	h := newHost(t)
	h.loadErr = errors.New("nft: refused")
	if s := h.run(0); !strings.Contains(s.Failed, "refused") {
		t.Errorf("%+v", s)
	}
}

// The count of the rules starts again with every load of the rules: what was dropped in the last minute is the sum of its rises.
func TestDroppedPacketsOfTheLastMinute(t *testing.T) {
	h := newHost(t)
	h.packets = 1000
	if s := h.run(0); s.Dropped != 0 {
		t.Errorf("what was dropped before anybody looked is not of the last minute: %+v", s)
	}
	h.packets = 1300
	if s := h.run(10); s.Dropped != 300 {
		t.Errorf("%+v", s)
	}
	h.packets = 50 // the rules were loaded again
	if s := h.run(10); s.Dropped != 350 {
		t.Errorf("%+v", s)
	}
	if s := h.run(120); s.Dropped != 0 {
		t.Errorf("old drops are still counted: %+v", s)
	}
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }
