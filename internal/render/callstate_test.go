// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// scriptPart is the text of a route of the script.
func scriptPart(t *testing.T, script, head string) string {
	t.Helper()
	i := strings.Index(script, "\n"+head+" {")
	if i < 0 {
		t.Fatalf("no %s", head)
	}
	s := script[i:]
	return s[:strings.Index(s, "\n}\n")]
}

func TestWhatIsKnownOfACallIsWrittenAndReadInTheSameOrder(t *testing.T) {
	r := callRoutes(true, false, nil)
	keep, set := scriptPart(t, r, "route[UP_KEEP]"), scriptPart(t, r, "route[UP_SET]")
	written := regexp.MustCompile(`\$dlg_var\((\w+)\);\n`).FindAllStringSubmatch(keep, -1)
	read := regexp.MustCompile(`s\.select,(\d+),\|\}.*\n.*\n\t\t\$dlg_var\((\w+)\)`).FindAllStringSubmatch(set, -1)
	if len(written) != len(callVars) || len(read) != len(callVars) {
		t.Fatalf("%d written, %d read, want %d", len(written), len(read), len(callVars))
	}
	for i, v := range callVars {
		if written[i][1] != v || read[i][2] != v || read[i][1] != fmt.Sprint(i+3) {
			t.Errorf("place %d: written %s, read %s from %s, want %s", i+3, written[i][1], read[i][2], read[i][1], v)
		}
	}
}

// A configuration without a feature leaves the place of its variables empty: the two nodes of a pair read the same places.
func TestAnUnusedVariableKeepsItsPlace(t *testing.T) {
	r := callRoutes(true, false, map[string]bool{"tsock": true})
	if strings.Contains(r, "tsock") || strings.Count(scriptPart(t, r, "route[UP_KEEP]"), `"|"`) != len(callVars)+2 || !strings.Contains(r, "s.select,8,|}") {
		t.Errorf("the places moved:\n%s", r)
	}
}

func TestTheTableOfTheAnsweredCallsIsCopiedOnAPairOnly(t *testing.T) {
	if alone := mustRender(t, base())["kamailio.cfg"]; strings.Contains(grepLine(alone, `"up=>`), "dmqreplicate") || strings.Contains(alone, "route(UP_LOAD)") || strings.Contains(alone, haStatusPath) {
		t.Error("a node without a peer has something of a pair")
	}
	k := callHead(7200, true)
	if !strings.Contains(k, `"up=>size=14;autoexpire=7200;dmqreplicate=1;"`) {
		t.Errorf("the entry does not run out with the longest call:\n%s", k)
	}
}

// On a pair, what is known is put into the dialog before the sender of a request is judged by it, and before the end of the dialog releases what it names.
func TestWhatIsKnownOfACallIsReadBeforeItIsNeeded(t *testing.T) {
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	k := f["kamailio.cfg"]
	if !regexp.MustCompile(`\n\t*route\(UP_LOAD\);\n\t*route\(INDIALOG_PEER\);`).MatchString(k) || strings.Count(k, "route(INDIALOG_PEER);") != 1 {
		t.Error("a request inside a call is judged before what is known of the call is read")
	}
	if !strings.HasPrefix(strings.TrimSpace(strings.SplitN(scriptPart(t, k, "event_route[dialog:end]"), "{", 2)[1]), "route(UP_LOAD);") {
		t.Error("the end of a dialog does not read what is known of the call first")
	}
}

// The SBC sends no BYE to an emergency call at the cap on its length: what is to happen to one there is the owner's to decide.
func TestAnEmergencyCallGetsNoBYEAtTheCap(t *testing.T) {
	r := scriptPart(t, callRoutes(true, false, nil), "route[CAP_CALL]")
	guard, bye := strings.Index(r, `$dlg_var(urgent) == "1" || $dlg_var(emergency) == "1"`), strings.Index(r, "dlg_bye(")
	if guard < 0 || bye < guard {
		t.Errorf("no guard before the BYE:\n%s", r)
	}
}

// Both nodes of a pair hold the call and what is known of it, and only one acts at the cap: the role is asked before a call is taken off the list, so that the standby still has it when it takes over. The dialog's own
// timer, which both nodes have, comes later; and the relay waits longer than that.
func TestOnlyTheActiveNodeActsAtTheCap(t *testing.T) {
	timer := scriptPart(t, callRoutes(true, false, nil), "route[CAP_TIMER]")
	asked, taken := strings.Index(timer, haStatusPath), strings.Index(timer, "$sht(capq=>$var(upk)) = $null;")
	if asked < 0 || taken < asked || !strings.Contains(timer[asked:taken], "return;") {
		t.Errorf("the standby takes the calls off its list:\n%s", timer)
	}
	if strings.Contains(callRoutes(false, false, nil), haStatusPath) {
		t.Error("a node alone asks for a role")
	}
	c := base()
	c.Timers.MaxCallSeconds = 7200
	f := mustRender(t, c)
	if !strings.Contains(f["kamailio.cfg"], `modparam("dialog", "default_timeout", 7440)`) {
		t.Error("the timer of the dialogs is not later than the cap")
	}
	if capWait >= 300 || !strings.Contains(callHead(7200, true), `"capq=>size=8;autoexpire=300;"`) {
		t.Error("the relay lets go of the call, or the standby forgets it, before the last timer")
	}
}

// The names the peers gave for themselves are copied to the other node of a pair, and taken into its DNS cache there: the BYEs it makes after a takeover need them.
func TestThePeersNamesAreCopiedOnAPairOnly(t *testing.T) {
	if alone := mustRender(t, base())["kamailio.cfg"]; strings.Contains(grepLine(alone, `"dnspeer=>`), "dmqreplicate") || strings.Contains(alone, "PEER_TAKE") {
		t.Error("a node without a peer has something of a pair")
	}
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	k := f["kamailio.cfg"]
	if !strings.Contains(grepLine(k, `"dnspeer=>`), "dmqreplicate=1;") || !strings.Contains(k, `"timer=peernames;route=PEER_TAKE;"`) {
		t.Error("the names are not copied, or not taken into the cache")
	}
	// a name that was given up leaves the cache of the other node too, and no name of the configuration is taken over
	take := scriptPart(t, k, "route[PEER_TAKE]")
	for _, want := range []string{"dns.add_", "dns.delete_a", "dns.delete_aaaa", `sht_iterator_start("pni", "dnspeer")`, `sht_iterator_start("pnd", "dnspeerin")`} {
		if !strings.Contains(take, want) {
			t.Errorf("route[PEER_TAKE] lacks %s", want)
		}
	}
}

// The role is read from the file osbc-ha writes, which says the role of the peer as well.
func TestTheStandbyIsKnownByItsOwnRole(t *testing.T) {
	re := regexp.MustCompile(standbyRe)
	for _, tc := range []struct {
		own  ha.Role
		peer string
		want bool
	}{{ha.Standby, "active", true}, {ha.Active, "standby", false}, {ha.Promoting, "standby", false}, {ha.Standby, "unknown", true}} {
		p := filepath.Join(t.TempDir(), "status.json")
		s := &ha.StatusFile{Path: p, State: func() ha.State { return ha.State{Role: tc.own, Term: 3} },
			Pair: func() *ha.PairStatus { return &ha.PairStatus{Peer: ha.PairPeer{Role: tc.peer, Quiesced: "no"}} }}
		if err := s.Sync(nil, nil); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p) //nolint:gosec // a file of the test's own directory
		if err != nil {
			t.Fatal(err)
		}
		if re.Match(b) != tc.want {
			t.Errorf("own role %v, peer %s: %s", tc.own, tc.peer, b)
		}
	}
}
