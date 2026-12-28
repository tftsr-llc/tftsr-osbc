// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Who the script lets in on a listener, and who the firewall lets reach the media address of that listener, are worked out in two places. Where they differ a call
// is set up and silent. This test reads both from the generated files, for every configuration of two links, two trunks, an allowed list and a rule, and compares.

var (
	twoListeners = []string{"192.0.2.10", "198.51.100.10"}
	twoMedia     = []string{"192.0.2.11", "198.51.100.11"}
)

// peer is somebody a call can come from, the address he sends SIP from, and the network of his media.
type peer struct {
	owner, sip, media string
	listed            bool // his network is written
}

// admits plays route[SRC_TRUSTED] for a packet: the tables are filled as event_route[htable:mod-init] and the resolver do it.
func admits(t *testing.T, script string, resolved []string, si, ri string) bool {
	t.Helper()
	body := between(script, "route[SRC_TRUSTED] {", "\n}\n")
	table := func(key string) bool { return strings.Contains(script, "$sht(trusted=>"+key+") = 1;") }
	holds := func(cond string) bool {
		for _, and := range strings.Split(cond, " && ") {
			ok := false
			for _, c := range strings.Split(strings.Trim(and, " "), " || ") {
				c = strings.TrimSuffix(strings.TrimPrefix(c, "(("), "))")
				switch {
				case strings.HasPrefix(strings.TrimLeft(c, "("), "is_in_subnet($si, "):
					n := netip.MustParsePrefix(strings.Split(c, `"`)[1])
					ok = ok || n.Contains(netip.MustParseAddr(si))
				case strings.Contains(c, "$si == "):
					ok = ok || strings.Split(c, `"`)[1] == si
				case strings.Contains(c, "$Ri == "):
					ok = ok || strings.Split(c, `"`)[1] == ri
				case strings.Contains(c, "$sht(trusted=>$si)"):
					ok = ok || table(si)
				case strings.Contains(c, "$sht(trusted=>$var(sk))"):
					ok = ok || table(si+"@"+ri)
				case strings.Contains(c, "$sht(dnstrusted=>$si)"):
					ok = ok || slices.Contains(resolved, si)
				default:
					t.Fatalf("a condition this test does not know: %q", c)
				}
			}
			if !ok {
				return false
			}
		}
		return true
	}
	for _, m := range regexp.MustCompile(`(?m)^\tif \((.*)\) \{\n\t\t\$var\(trusted\) = ([01]);\n\t\treturn;`).FindAllStringSubmatch(body, -1) {
		if holds(m[1]) {
			return m[2] == "1"
		}
	}
	return false
}

// realmAddress is the media address of a realm in the relay's configuration.
func realmAddress(conf, realm string) string {
	return strings.Fields(strings.ReplaceAll(between(conf, realm+"/", "\n"), ";", " "))[0][len(realm)+1:]
}

func TestTheFirewallLetsInTheMediaOfEverybodyTheScriptLetsIn(t *testing.T) {
	const named, direct, allowed, ruled = "203.0.113.70", "203.0.113.5", "203.0.113.90", "203.0.113.100"
	bools := []bool{false, true}
	seen := map[string]int{}
	for _, host := range []string{"203.0.113.66", "sip.carrier.example"} {
		for _, local := range []string{"", twoListeners[1]} {
			for _, own := range []string{"", twoMedia[0], twoMedia[1]} {
				for _, trunkList := range bools {
					for _, secList := range bools {
						for _, secSource := range []string{"", allowed + "/32", "pbx.example.com"} {
							for _, rule := range []string{"", "allow", "allow here", "reject"} {
								c := nicConfig()
								c.Listen = config.Listen{Address: twoListeners[0], Addresses: twoListeners[1:], UDPPort: 5060}
								c.RTPEngine.MediaAddresses = twoMedia
								c.Interfaces = []config.Interface{
									{Name: "eno1", Kind: "ethernet", Role: "service", Addresses: []string{twoListeners[0] + "/24", twoMedia[0] + "/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
									{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{twoListeners[1] + "/24", twoMedia[1] + "/24"}, Gateway: "198.51.100.1"},
									{Name: "eno9", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}, HTTPSPort: 8443, SSHPort: 22},
								}
								c.Trunks = []config.Trunk{
									{Name: "plain", Host: direct, Port: 5060, Transport: "udp", MediaNetworks: []string{"10.1.0.0/24"}},
									{Name: "tested", Host: host, Port: 5060, Transport: "udp", LocalAddress: local, MediaAddress: own},
								}
								c.Routes, c.Security.AllowedSources, c.Classification = nil, nil, nil
								if trunkList {
									c.Trunks[1].MediaNetworks = []string{"10.2.0.0/24"}
								}
								if secList {
									c.Security.MediaNetworks = []string{"10.3.0.0/24"}
								}
								peers := []peer{{"plain", direct, "10.1.0.0/24", true}}
								var resolved []string
								if secSource != "" {
									c.Security.AllowedSources = []string{secSource}
									peers = append(peers, peer{"allowed", allowed, "10.3.0.0/24", secList})
									if secSource == "pbx.example.com" {
										resolved = append(resolved, allowed)
									}
								}
								if rule != "" {
									r := config.ClassificationRule{Name: "r", Action: strings.Fields(rule)[0], Sources: []string{ruled}}
									if rule == "allow here" {
										r.LocalAddress = twoListeners[1]
									}
									c.Classification = []config.ClassificationRule{r}
									peers = append(peers, peer{"ruled", ruled, "10.3.0.0/24", secList})
								}
								if host == "sip.carrier.example" {
									resolved = append(resolved, named)
									c.Trunks[1].Sources = []string{"203.0.113.66"} // several listeners need them
									peers = append(peers, peer{"tested", named, "10.2.0.0/24", trunkList})
								}
								peers = append(peers, peer{"tested", "203.0.113.66", "10.2.0.0/24", trunkList})
								name := fmt.Sprintf("%s local %q media %q list %v, security %q list %v, rule %q", host, local, own, trunkList, secSource, secList, rule)

								files, err := Kamailio(c)
								if err != nil {
									t.Fatalf("%s: %v", name, err)
								}
								script := files["kamailio.cfg"] + files["routes.cfg"]
								for _, h := range []string{"sip.carrier.example", "pbx.example.com"} {
									if want := host == h || secSource == h; strings.Contains(files["osbc-dns.json"], h) != want {
										t.Fatalf("%s: the resolver asks for %s: %v", name, h, !want)
									}
								}

								users := map[string][]peer{} // by media address
								for _, ri := range twoListeners {
									realm := strings.Split(between(script, `if ($Ri == "`+ri+"\") {\n\t\t$var(cr) = \"", `";`+"\n\t}"), `"`)[3]
									for _, p := range peers {
										if admits(t, script, resolved, p.sip, ri) {
											m := realmAddress(files["rtpengine.conf"], realm)
											users[m] = append(users[m], p)
										}
									}
								}
								for _, p := range peers { // the trunk's own side, of a call that goes to it
									if block := between(script, `if ($var(rt) =~ "^`+p.owner+`$") {`, "\n\t}\n"); block != "" {
										m := realmAddress(files["rtpengine.conf"], strings.Split(between(block, "$var(trealm) = ", ";"), `"`)[1])
										users[m] = append(users[m], p)
									}
								}
								for _, m := range twoMedia {
									want := "open"
									if len(users[m]) > 0 && !slices.ContainsFunc(users[m], func(p peer) bool { return !p.listed }) {
										var nets []string
										for _, p := range users[m] {
											nets = append(nets, p.media)
										}
										slices.Sort(nets)
										want = strings.Join(slices.Compact(nets), ", ")
									}
									got := "closed"
									for _, l := range strings.Split(files["osbc.nft"], "\n") {
										if _, to, ok := strings.Cut(l, "daddr {"); ok && strings.Contains(l, "16384-65535") && strings.HasSuffix(l, "accept") && slices.Contains(strings.Fields(strings.NewReplacer(",", " ", "}", " ").Replace(to)), m) {
											got = "open"
											if _, from, ok := strings.Cut(l, "saddr { "); ok {
												got, _, _ = strings.Cut(from, " }")
											}
										}
									}
									if got != want {
										t.Errorf("%s: %s is %q in the firewall, and %q by the script (%+v)", name, m, got, want, users[m])
									}
									seen[want]++
								}
							}
						}
					}
				}
			}
		}
	}
	if len(seen) < 5 {
		t.Errorf("the configurations are too much alike: %v", seen)
	}
}

// mediaCaller plays route[MEDIA_CALLER].
func mediaCaller(t *testing.T, script string, resolved []string, si, ri string) string {
	t.Helper()
	body := between(script, "route[MEDIA_CALLER] {", "\n}\n")
	words := strings.Split(body, `"`)[1]
	for _, m := range regexp.MustCompile(`(?m)^\tif \((.*)\) \{\n\t\t\$var\(csrc\) = "([^"]*)";\n\t\treturn;`).FindAllStringSubmatch(body, -1) {
		hit := strings.Contains(m[1], `$si == "`+si+`"`) && (!strings.Contains(m[1], "$Ri ==") || strings.Contains(m[1], `$Ri == "`+ri+`"`))
		if hit || (strings.Contains(m[1], "$sht(dnstrusted=>$si) != $null") && slices.Contains(resolved, si)) {
			return m[2]
		}
	}
	return words
}

// An address a host name resolved to is in no list of the configuration: nobody chose anything for a call from there, and a guess can silence it.
func TestACallFromAResolvedAddressGetsNoChoice(t *testing.T) {
	c := base()
	c.Trunks = []config.Trunk{
		{Name: "named", Host: "sip.carrier.example", Sources: []string{"203.0.113.5"}, Port: 5060, Transport: "udp", MediaSource: config.MediaSourceSignalled},
		{Name: "other", Host: "203.0.113.6", Port: 5060, Transport: "udp", MediaSource: config.MediaSourceLearned},
	}
	c.Routes = nil
	c.Security.MediaSource, c.Security.AllowedSources = config.MediaSourceSignalled, []string{"198.51.100.0/24"}
	script := mustRender(t, c)["routes.cfg"]
	strict := config.MediaSourceFlags(config.MediaSourceSignalled)
	// the resolver stores all the addresses of the name, also those that are written
	resolved := []string{"203.0.113.5", "203.0.113.70"}
	for si, want := range map[string]string{"203.0.113.5": strict, "203.0.113.70": "", "203.0.113.6": "strict-source", "198.51.100.7": strict} {
		if got := mediaCaller(t, script, resolved, si, ""); got != want {
			t.Errorf("a call from %s: %q, want %q", si, got, want)
		}
	}
	c.Trunks = c.Trunks[1:]
	if r := between(mustRender(t, c)["routes.cfg"], "route[MEDIA_CALLER] {", "\n}\n"); strings.Contains(r, "dnstrusted") {
		t.Errorf("without host names there is no such table:\n%s", r)
	}
}
