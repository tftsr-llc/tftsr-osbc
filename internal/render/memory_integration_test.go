// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// longestLists gives c the longest lists of routing rules and number rules, each rule with as many destinations as it may have and in both modes. The last rule
// takes the ordinary test call, which passes all the others.
func longestLists(c *config.Config) {
	first := c.Trunks[0].Name
	c.Routes = nil
	to := []string{first}
	for i := range config.MaxRoutingDestinations - 1 {
		to = append(to, fmt.Sprintf("to%d", i))
		c.Trunks = append(c.Trunks, config.Trunk{Name: to[i+1], Host: fmt.Sprintf("203.0.113.%d", 100+i), Port: 5060, Transport: "udp"})
	}
	for i := range config.MaxRoutingRules - 1 {
		c.Routing = append(c.Routing, config.RoutingRule{Name: fmt.Sprintf("r%d", i), FromTrunks: []string{first}, Prefix: fmt.Sprint(20000 + i), To: to, Mode: []string{"", config.RoutingParallel}[i%2]})
	}
	c.Routing = append(c.Routing, config.RoutingRule{Name: "last", Prefix: "1", To: []string{first}})
	for i := range config.MaxNumberRules {
		c.NumberRules = append(c.NumberRules, config.NumberRule{Name: fmt.Sprintf("n%d", i), Stage: config.NumberInbound, Pattern: fmt.Sprintf("%d*", 30000+i), AddPrefix: "1"})
	}
}

// moreTrunks fills c up to n trunks, each with a limit of its calls and of its calls per second.
func moreTrunks(c *config.Config, n int) {
	for i := range n - len(c.Trunks) {
		c.Trunks = append(c.Trunks, config.Trunk{Name: fmt.Sprintf("x%d", i), Host: fmt.Sprintf("198.18.%d.%d", i/250, 1+i%250), Port: 5060, Transport: "udp", MaxCalls: 100, MaxCPS: 10})
	}
}

// With calls that may be marked, the lookup by location, the setting that leaves some calls out of it and the rules of the sources.
func TestTheLongestRuleListsPassKamailioCheck(t *testing.T) {
	c := lostRenderConfig()
	c.Trunks[0].EmergencyByRules = true
	longestLists(&c)
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureLoST))
	if err != nil {
		t.Fatal(err)
	}
	if out := checkWithKamailio(t, f); !strings.Contains(out, "config file ok") {
		t.Fatalf("unexpected kamailio output:\n%s", out)
	}
}

// The largest of the usual configurations: as many trunks as there may be, each with both limits, and the longest lists. The check ends before the modules and the
// routes are set up, so it does not say that the service starts: it does, takes a call, and has memory left.
func TestTheServiceStartsAndTakesACallWithTheMostTrunksAndTheLongestLists(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.Emergency = &config.Emergency{Numbers: []string{"911"}}
		longestLists(c)
		moreTrunks(c, config.MaxTrunks)
	}, nil)
	before := s.privateMemory()
	if got := s.probe("normal-call"); got != "OK" {
		t.Fatalf("a call: %s", got)
	}
	after := s.privateMemory()
	t.Logf("private memory of the largest process: %.1f MB after the start, %.1f MB after a call, of %d", before, after, config.PrivateMemoryMB)
	if after > config.CheckMemoryMB || after < 100 {
		t.Errorf("%.1f MB: more than the check allows a configuration, or not read", after)
	}
}

// privateMemory is what the process that uses most has taken of its private memory, in megabytes.
func (s *sbc) privateMemory() float64 {
	s.t.Helper()
	out, err := s.exec("kamcmd", "pkg.stats")
	if err != nil {
		s.t.Fatalf("%v\n%s", err, out)
	}
	most := 0
	for _, m := range regexp.MustCompile(`(?m)^\s*real_used: (\d+)`).FindAllStringSubmatch(out, -1) {
		n, _ := strconv.Atoi(m[1])
		most = max(most, n)
	}
	return float64(most) / (1 << 20)
}

// TooLargeConfiguration is a configuration the model takes and the check does not, for its size alone.
func TooLargeConfiguration() config.Config {
	c := base()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	moreTrunks(&c, config.MaxTrunks)
	for i := range c.Trunks { // the options that take the most room in the script
		c.Trunks[i].MaxCalls, c.Trunks[i].EmergencyReserved = 100, 10
		if strings.HasPrefix(c.Trunks[i].Name, "x") { // only a trunk whose host is an address may have alternates
			for j := range config.MaxAlternates {
				c.Trunks[i].Alternates = append(c.Trunks[i].Alternates, config.Alternate{Host: fmt.Sprintf("198.19.%d.%d", i/250+j*4, 1+i%250), Port: 5060})
			}
		}
	}
	return c
}

// CheckInstalled is the check of an installed configuration (under root) by the real Kamailio.
func CheckInstalled(root string, mb int) (string, error) {
	return run(100*time.Second, "", nil, "docker", "run", "--rm", "--network=none", "--cap-drop=ALL", "--read-only",
		"-v", root+"/etc/kamailio:/etc/kamailio:ro", testimage.SBC(), "kamailio", "-M", strconv.Itoa(mb), "-c", "-f", "/etc/kamailio/kamailio.cfg")
}

// FixtureDir is a folder a container can read, removed after the test.
func FixtureDir(t *testing.T) string { return mkFixtureDir(t, "apply-") }
