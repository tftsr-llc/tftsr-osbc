// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// dispatchRoutes: 3000 routes of six digits to the first trunk and a few hand-made ones that overlap each other, start with zero, and are as
// long as a prefix may be, to the first ("A") and the second ("B", at the probe's second port).
func dispatchRoutes(c *config.Config, ip string) map[string]string {
	c.Routes = nil
	c.Trunks = []config.Trunk{
		{Name: "carrier-a", Host: ip, Port: 5080, Transport: "udp"},
		{Name: "carrier-a-b", Host: ip, Port: 5081, Transport: "udp"},
	}
	want := map[string]string{}
	add := func(prefix, trunk string) {
		name := fmt.Sprintf("r%d", len(want))
		c.Routes = append(c.Routes, config.Route{Name: name, Prefix: prefix, Trunk: trunk})
		want[prefix] = map[string]string{"carrier-a": "A", "carrier-a-b": "B"}[trunk]
	}
	for i := 0; i < 3000; i++ {
		add(fmt.Sprintf("9%05d", i), "carrier-a")
	}
	for _, r := range [][2]string{
		{"1", "carrier-a"}, {"1800", "carrier-a-b"}, {"18005", "carrier-a"}, {"1800555", "carrier-a-b"}, {"9000", "carrier-a-b"},
		{"44", "carrier-a-b"}, {"0", "carrier-a"}, {"00", "carrier-a-b"}, {"007", "carrier-a"},
		{"12345678901234567890123456789012", "carrier-a-b"}, // 32 digits, the longest a prefix may be
	} {
		add(r[0], r[1])
	}
	return want
}

// model is the rule the routes are meant to follow: after one optional "+" the number must be all digits, and the longest route prefix it starts with wins.
func model(prefixes map[string]string, number string) string {
	n := strings.TrimPrefix(number, "+")
	if n == "" {
		return "404"
	}
	for _, r := range n {
		if r < '0' || r > '9' {
			return "404"
		}
	}
	for l := len(n); l >= 1; l-- {
		if t, ok := prefixes[n[:l]]; ok {
			return t
		}
	}
	return "404"
}

func dispatchNumbers(prefixes map[string]string) []string {
	numbers := []string{
		"15551234567", "+15551234567", "18001234567", "+18001234567", "18005001234", "18005551212", "180055512", "1800555", "180055", "18005", "1800", "180", "18", "1",
		"900000", "9000", "90000", "9000001", "900100", "902999", "902999123", "903000", "9100", "9", "99999",
		"441234", "44", "4", "0", "00", "0123", "00123", "007", "0071", "+0123", "5", "55555",
		"12345678901234567890123456789012", "123456789012345678901234567890123", "1234567890123456789012345678901", "+12345678901234567890123456789012",
		"1800abc", "abc", "NOUSER", "++1800", "+", "1800+5", "18-00", "1800.5",
	}
	keys := make([]string, 0, len(prefixes))
	for p := range prefixes {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	rnd := rand.New(rand.NewSource(7)) //nolint:gosec // a repeatable sample, not a secret
	for i := 0; i < 60; i++ {
		p := keys[rnd.Intn(len(keys))]
		n := p
		if cut := rnd.Intn(len(p) + 1); i%3 == 0 && cut > 0 {
			n = p[:cut]
		}
		for j := rnd.Intn(4); j > 0; j-- {
			n += fmt.Sprint(rnd.Intn(10))
		}
		if i%5 == 0 {
			n = "+" + n
		}
		numbers = append(numbers, n)
	}
	seen := map[string]bool{}
	var out []string
	for _, n := range numbers {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// The routes of a table of 3000 and of a dozen hand-made ones that overlap send every number where the longest-prefix rule says, on a running Kamailio.
func TestEveryNumberGoesWhereTheLongestPrefixSays(t *testing.T) {
	var prefixes map[string]string
	s := startSBCConfig(t, func(c *config.Config) { prefixes = dispatchRoutes(c, c.Listen.Address) }, nil)
	numbers := dispatchNumbers(prefixes)
	got := s.probeAsyncFor(300*time.Second, "dial="+strings.Join(numbers, ","))()
	seen := map[string]string{}
	for _, f := range strings.Fields(got) {
		n, where, _ := strings.Cut(f, "=")
		seen[n] = where
	}
	if len(seen) != len(numbers) {
		t.Fatalf("want %d answers, got %d:\n%s", len(numbers), len(seen), got)
	}
	routed := map[string]int{}
	for _, n := range numbers {
		want := model(prefixes, n)
		routed[want]++
		if seen[n] != want {
			t.Errorf("number %q went to %q, want %q", n, seen[n], want)
		}
	}
	if routed["A"] < 15 || routed["B"] < 5 || routed["404"] < 10 {
		t.Errorf("the sample must exercise every outcome: %v", routed)
	}
}

// Mutations: each breaks one rule in the script and the same probe must notice.
func TestTheDispatchProbeSeesABrokenRule(t *testing.T) {
	for name, mut := range map[string][2]string{
		"the shortest prefix wins":           {"$var(found) == 0 && ", ""},
		"a plus is not taken off":            {`if ($var(num) =~ "^[+].") {`, `if (0) {`},
		"anything is looked up":              {`$var(num) =~ "^[0-9]+$"`, `$var(num) =~ "^[0-9a-z]"`},
		"the longest prefix is ignored":      {`$var(nl) >= 32`, `$var(nl) >= 99`},
		"a name matches inside a longer one": {`=~ "^carrier-a$"`, `=~ "carrier-a"`},
		"no user part is routed":             {`if ($rU == $null) {`, `if (0) {`},
	} {
		t.Run(name, func(t *testing.T) {
			var prefixes map[string]string
			s := startSBCConfig(t, func(c *config.Config) { prefixes = dispatchRoutes(c, c.Listen.Address) }, func(f Files) {
				if !strings.Contains(f["routes.cfg"], mut[0]) {
					t.Fatalf("%q not in routes.cfg; update this test", mut[0])
				}
				f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], mut[0], mut[1])
			})
			numbers := dispatchNumbers(prefixes)
			got := s.probeAsyncFor(300*time.Second, "dial="+strings.Join(numbers, ","))()
			seen := map[string]string{}
			for _, f := range strings.Fields(got) {
				n, where, _ := strings.Cut(f, "=")
				seen[n] = where
			}
			wrong := 0
			for _, n := range numbers {
				if seen[n] != model(prefixes, n) {
					wrong++
				}
			}
			if wrong == 0 {
				t.Errorf("the probe did not notice %q:\n%s", name, got)
			}
		})
	}
}

// The most routes a configuration may hold start Kamailio and route, the first and the last of them included.
func TestTheMostRoutesAllowedStartAndRoute(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.Routes = nil
		for i := 0; i < config.MaxRoutes; i++ {
			c.Routes = append(c.Routes, config.Route{Name: fmt.Sprintf("r%d", i), Prefix: fmt.Sprintf("9%05d", i), Trunk: "carrier-a"})
		}
	}, nil)
	got := s.probeAsyncFor(120*time.Second, fmt.Sprintf("dial=900000,9000001234,9%05d,+9%05d1234,9%05d,9%05d1234,9", config.MaxRoutes-1, config.MaxRoutes-1, config.MaxRoutes, config.MaxRoutes))()
	last, past := fmt.Sprintf("9%05d", config.MaxRoutes-1), fmt.Sprintf("9%05d", config.MaxRoutes)
	want := fmt.Sprintf("900000=A 9000001234=A %s=A +%s1234=A %s=404 %s1234=404 9=404", last, last, past, past)
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// The media relay runs on the file the renderer produced, and it uses every address on its one interface line: with an IPv4 and an IPv6
// address an IPv4 call is anchored on the IPv4 one (a relay that kept only the last address would answer with the IPv6 one, and the
// SBC's check of the SDP would refuse it).
func TestTheRelayRunsOnTheRenderedConfiguration(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) { c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "::1"} }, nil)
	b, err := os.ReadFile(filepath.Join(s.dir, "rtpengine.conf"))
	if err != nil || !strings.Contains(string(b), "\ninterface = 127.0.0.1;::1\n") {
		t.Fatalf("the relay's configuration lacks the interfaces (%v):\n%s", err, b)
	}
	if got := s.probe("normal-call"); got != "OK" {
		t.Errorf("a call through the relay: %s", got)
	}
}

// Mutation: with the addresses on separate lines the daemon keeps only the last, and the probe notices.
func TestTheProbeSeesARelayThatKeepsOnlyTheLastAddress(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) { c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "::1"} }, func(f Files) {
		f["rtpengine.conf"] = strings.Replace(f["rtpengine.conf"], "interface = 127.0.0.1;::1\n", "interface = 127.0.0.1\ninterface = ::1\n", 1)
	})
	if got := s.probe("normal-call"); got == "OK" {
		t.Error("a relay that keeps only the last address anchored an IPv4 call")
	}
}
