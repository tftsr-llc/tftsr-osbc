// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// What a node must know of a call that it took over (docs/HA-REPLICATION.md, "What a call is on the other node"): Kamailio copies the variables of a dialog when its INVITE goes
// out, and what the script learns later is in a table of its own.

// movedPairWith is movedPair with a change of the configuration of both nodes. trunk is the address of the probe, which both nodes send to.
func movedPairWith(t *testing.T, change func(c *config.Config, trunk string), edit func(id int, f Files)) (a, b *sbc) {
	t.Helper()
	trunk := ""
	a, b = startPairEdited(t, func(c *config.Config) {
		if trunk == "" {
			trunk = c.Trunks[0].Host
		}
		c.Trunks[0].Host = trunk
		change(c, trunk)
	}, edit)
	pairIsUp(t, a, b)
	return a, b
}

// nowhere is an address that answers nothing.
const nowhere = "192.0.2.1"

// secondTrunk is the configurations in which a call goes to an address that does not answer at first, and is answered by the trunk "two" (or the second address of "one").
func secondTrunk(how string) func(c *config.Config, trunk string) {
	return func(c *config.Config, trunk string) {
		one := config.Trunk{Name: "one", Host: nowhere, Port: 5091, Transport: "udp", Sources: []string{nowhere}}
		two := config.Trunk{Name: "two", Host: trunk, Port: 5092, Transport: "udp", Sources: []string{trunk}}
		rule := config.RoutingRule{Name: "all", Prefix: "1555", To: []string{"one", "two"}}
		switch how {
		case "fork":
			rule.Mode = "parallel"
		case "address":
			one.Alternates = []config.Alternate{{Host: trunk, Port: 5092}}
			one.Sources = append(one.Sources, trunk)
			rule.To = []string{"one"}
		}
		c.Trunks = append(c.Trunks, one, two)
		c.Routing = []config.RoutingRule{rule}
	}
}

// The trunk that took a call is not the one its INVITE went to at first. On the node that took the call over, the caller's requests go to the trunk that has the call, and that trunk's
// requests are taken.
func TestACallThatMovedToAnotherTrunkGoesOnAfterATakeover(t *testing.T) {
	for _, how := range []string{"list", "fork", "address"} {
		for _, by := range []string{"caller", "trunk", "reinvite"} {
			t.Run(how+"/"+by, func(t *testing.T) {
				a, b := movedPairWith(t, secondTrunk(how), nil)
				takenOver(t, a, b, "moved-far-"+by, "OK")
			})
		}
	}
}

// takenOver makes the call of the scenario through a, loses a, and says how the call ended through b.
func takenOver(t *testing.T, a, b *sbc, scenario, want string) {
	t.Helper()
	result := a.probeAsync(scenario)
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	a.killKamailio()
	a.moveCallsTo(b)
	if got := result(); got != want {
		t.Errorf("%s: %q, want %q", scenario, got, want)
	}
	wait(t, 10*time.Second, "the call is gone from the node that took it over", func() bool { return b.callSlots() == 0 })
}

// A trunk that is known by a host name and names no sources is believed at the address its answer came from. The node that took the call over knows it too.
func TestATrunkKnownByItsNameIsBelievedAfterATakeover(t *testing.T) {
	for _, by := range []string{"trunk", "reinvite"} {
		t.Run(by, func(t *testing.T) {
			a, b := movedPairWith(t, func(c *config.Config, _ string) {
				c.Trunks[0].Host, c.Trunks[0].Sources = "carrier.test", nil
				c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
			}, func(_ int, f Files) {
				// the name is in /etc/hosts of the containers, which Kamailio reads when its own cache does not ask a DNS server
				f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], "\nauto_aliases=no\n", "\nauto_aliases=no\nuse_dns_cache=off\n", 1)
			})
			takenOver(t, a, b, "moved-"+by, "OK")
		})
	}
}

// A side that names itself by a host name is sent the SBC's own BYE at the address it signals from (route[PEER_NAMES]). The node that took the call over knows it too.
func TestTheByesOfTheNodeThatTookOverReachPeersKnownByName(t *testing.T) {
	skipWhenTopologyIsForced(t, "the names are read in the Contact as the peers wrote it")
	a, b := movedPairWith(t, func(*config.Config, string) {}, nil)
	result := a.probeAsync("moved-named-sbc")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	time.Sleep(5 * time.Second) // the names are taken into the cache of the other node within seconds
	a.killKamailio()
	a.moveCallsTo(b)
	a.waitFor("moved-1", 10*time.Second)
	b.endAllDialogs()
	if got := result(); got != "trunk=BYE caller=BYE" {
		t.Errorf("the ends of the call: %q", got)
	}
}

// The relay's session of a call whose answer held the offer is released by the node on which the call ends.
func TestALateOfferCallReleasesItsMediaAfterATakeover(t *testing.T) {
	for by, want := range map[string]string{"caller": "OK", "trunk": "OK", "sbc": "trunk=BYE caller=BYE"} {
		t.Run(by, func(t *testing.T) {
			a, b := movedPairWith(t, func(*config.Config, string) {}, nil)
			result := a.probeAsync("moved-late-" + by)
			a.waitFor("established", 20*time.Second)
			heldBy(t, b)
			// the sessions of the relay are copied by a store that these containers do not have
			if got := b.probe("relay-late"); got != "calls=1" {
				t.Fatal(got)
			}
			a.killKamailio()
			a.moveCallsTo(b)
			a.waitFor("moved-1", 10*time.Second)
			if by == "sbc" {
				b.endAllDialogs()
			}
			if got := result(); got != want {
				t.Errorf("the ends of the call: %q, want %q", got, want)
			}
			wait(t, 5*time.Second, "the relay holds nothing", func() bool { return b.probe("ng-count") == "calls=0" })
		})
	}
}

// shortAge makes a call long after a few seconds: max_call_seconds is at least an hour.
func shortAge(f Files) {
	f["kamailio.cfg"] = regexp.MustCompile(`age=>size=14;autoexpire=\d+;`).ReplaceAllString(f["kamailio.cfg"], "age=>size=14;autoexpire=3;")
}

// A call older than max_call_seconds goes on: it is noted for the alarm, both ends are told nothing, its media stays, and it ends when a person ends it.
func TestACallOlderThanMaxCallSecondsGoesOnAndIsReportedLong(t *testing.T) {
	for name, scenario := range map[string]string{"a call": "moved-regular-sbc", "an emergency call": "moved-sbc"} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, nil, func(f Files) {
				if !strings.Contains(f["kamailio.cfg"], "age=>size=14;autoexpire=43200;") {
					t.Fatal("the table of the ages is not the one this test shortens")
				}
				shortAge(f)
			})
			result := s.probeAsync(scenario)
			s.waitFor("established", 20*time.Second)
			wait(t, 30*time.Second, "the call is noted as long", func() bool { return strings.Contains(s.kamcmd("htable.dump", "longc"), "name:") })
			time.Sleep(5 * time.Second)
			if n := len(s.dialogStates()); n != 1 || s.callSlots() != 1 || len(s.records()) != 0 {
				t.Fatalf("the call was acted on: %d dialogs, %d slots", n, s.callSlots())
			}
			s.moveCallsTo(s)
			s.waitFor("moved-1", 10*time.Second)
			s.endAllDialogs() // a person
			if got := result(); got != "trunk=BYE caller=BYE" {
				t.Errorf("the ends of the call: %s", got)
			}
			wait(t, 10*time.Second, "nothing is held", func() bool {
				return s.callSlots() == 0 && !strings.Contains(s.kamcmd("htable.dump", "longc"), "name:") && strings.HasPrefix(s.probe("ng-count"), "calls=0")
			})
		})
	}
}

// notCopied takes the copy to the other node from one table of a node's configuration.
func notCopied(t *testing.T, f Files, table string) {
	re := regexp.MustCompile(`("` + table + `=>[^"\n]*?)dmqreplicate=1;`)
	if !re.MatchString(f["kamailio.cfg"]) {
		t.Errorf("the table %s is not one that is copied: this test does not test what it says", table)
	}
	f["kamailio.cfg"] = re.ReplaceAllString(f["kamailio.cfg"], "$1")
}

// A partner of a release that does not send what is known of a call: a call that needs none of it goes on, as it did.
func TestACallFromAnOlderPartnerGoesOnAsBefore(t *testing.T) {
	a, b := movedPairWith(t, func(*config.Config, string) {}, func(id int, f Files) {
		if id == 1 {
			notCopied(t, f, "up")
		}
	})
	takenOver(t, a, b, "moved-caller", "OK")
}

// A call to 911 that finds its trunk full on the node that took the calls over goes over the limit: no call is ended for it.
func TestAnEmergencyCallAtAFullTrunkEndsNothingAfterATakeover(t *testing.T) {
	a, b := movedPairWith(t, func(c *config.Config, _ string) { preemptConfig(c) }, nil)
	result := a.probeAsync("moved-preempt")
	a.waitFor("established", 20*time.Second)
	wait(t, 15*time.Second, "the node holds the calls", func() bool { return len(b.dialogStates()) == 3 })
	a.killKamailio()
	a.moveCallsTo(b)
	if got := result(); !strings.HasPrefix(got, "byes=0 trunk=false,") || !strings.Contains(got, "caller=false,") || !strings.HasSuffix(got, "emergency=true") {
		t.Errorf("%s", got)
	}
}

// The end of a call that the other node never hears of leaves that node with the call: nothing ends it there by time, it counts against the license when that node is
// active, and a person finds it in the list of calls and ends it. Bounding this without a person needs the nodes to compare their calls (not built).
func TestACallWhoseEndWasNotCopiedStaysOnTheStandbyUntilAPersonEndsIt(t *testing.T) {
	a, b := movedPairWith(t, func(*config.Config, string) {}, func(id int, f Files) {
		if id == 2 {
			const hear = "dmq_handle_message();"
			if !strings.Contains(f["kamailio.cfg"], hear) {
				t.Fatal("the line that takes the peer's messages is not there")
			}
			f["kamailio.cfg"] = strings.Replace(f["kamailio.cfg"], hear, `if ($sht(admit=>deaf) == 1) {
				sl_send_reply("200", "OK");
				exit;
			}
			`+hear, 1)
		}
	})
	result := a.probeAsync("moved-regular-sbc")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	listed := func() []sigstatus.Call {
		var ids []string
		for _, m := range regexp.MustCompile(`call-id:\s*(\S+)`).FindAllStringSubmatch(b.kamcmd("dlg.briefing", "cF"), -1) {
			ids = append(ids, m[1])
		}
		return sigstatus.Calls(func(string, ...string) ([]byte, error) { return []byte(b.kamcmd("htable.dump", "live")), nil }, ids)
	}
	wait(t, 15*time.Second, "the other node knows the age and the trunk of the call", func() bool {
		l := listed()
		return len(l) == 1 && l[0].Trunk != "" && !l[0].Answered.IsZero()
	})
	b.kamcmd("htable.seti", "admit", "deaf", "1")
	a.endAllDialogs()
	wait(t, 15*time.Second, "the call is gone from the node it was on", func() bool { return a.callSlots() == 0 })
	time.Sleep(3 * time.Second)
	if st, l := b.dialogStates(), listed(); len(st) != 1 || st[0] != "4" || len(l) != 1 || l[0].Trunk == "" {
		t.Fatalf("the other node: %v %+v", st, l)
	}
	t.Cleanup(func() {
		if t.Failed() { // seen once: the leftover was still listed 30 s after it was ended, and nothing told what was left of it
			t.Logf("the node that was told to end the call:\n%s\n%s", b.kamcmd("dlg.briefing", "cFSt"), b.kamcmd("htable.dump", "live"))
		}
	})
	b.endAllDialogs()
	// The node sends the BYEs itself and keeps the call until one is answered, or for 30 s (fr_timer) if neither is, as here: measured 30.2 s. The wait is twice that.
	wait(t, 60*time.Second, "a person ended the leftover", func() bool {
		return len(listed()) == 0 && !strings.Contains(b.kamcmd("htable.dump", "live"), "name:")
	})
	a.moveCallsTo(b)
	_ = result()
}

// The media_source of the trunk that took a call after the first one failed is what the node that took it over knows: not that of the trunk its INVITE went to at first.
func TestTheMediaSourceOfAMovedCallIsTheOtherNodesToo(t *testing.T) {
	for _, k := range []struct{ name, first, second string }{
		{"restrictive then any", config.MediaSourceSignalled, ""},
		{"any then restrictive", "", config.MediaSourceSignalled},
	} {
		t.Run(k.name, func(t *testing.T) {
			a, b := movedPairWith(t, func(c *config.Config, trunk string) {
				secondTrunk("list")(c, trunk)
				c.Trunks[len(c.Trunks)-2].MediaSource, c.Trunks[len(c.Trunks)-1].MediaSource = k.first, k.second
			}, nil)
			result := a.probeAsync("moved-far-reinvite")
			a.waitFor("established", 20*time.Second)
			heldBy(t, b)
			// the last two places of the entry are tsrc and csrc (callVars)
			want := regexp.MustCompile(`\|` + config.MediaSourceFlags(k.second) + `\|[^|\n]*\n`)
			wait(t, 10*time.Second, "the entry names the choice of the trunk that has the call", func() bool {
				return want.MatchString(b.kamcmd("htable.dump", "up"))
			})
			a.killKamailio()
			a.moveCallsTo(b)
			if got := result(); got != "OK" {
				t.Errorf("the call after the takeover: %q", got)
			}
		})
	}
}
