// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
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
	r := callRoutes(nil)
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
	r := callRoutes(map[string]bool{"tsock": true})
	if strings.Contains(r, "tsock") || strings.Count(scriptPart(t, r, "route[UP_KEEP]"), `"|"`) != len(callVars)+2 || !strings.Contains(r, "s.select,8,|}") {
		t.Errorf("the places moved:\n%s", r)
	}
}

func TestTheTableOfTheAnsweredCallsIsCopiedOnAPairOnly(t *testing.T) {
	if alone := mustRender(t, base())["kamailio.cfg"]; strings.Contains(grepLine(alone, `"up=>`), "dmqreplicate") || strings.Contains(alone, "route(UP_LOAD)") {
		t.Error("a node without a peer has something of a pair")
	}
	k := callHead(7200, true)
	if !strings.Contains(k, "\"up=>size=14;"+keepTable("up")+"dmqreplicate=1;\"") {
		t.Errorf("the entry does not stay as long as the call:\n%s", k)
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

// What the script writes into the dialog after the INVITE has gone out is not in the copy the other node got: it is in the table.
func TestWhatAMoveChangesIsKnownToTheOtherNode(t *testing.T) {
	for _, v := range []string{"tsrc", "csrc"} {
		if !slices.Contains(callVars, v) {
			t.Errorf("%s is not in the table", v)
		}
		if !unusedCallVars(mainData{})[v] || unusedCallVars(mainData{MediaSrc: true})[v] {
			t.Errorf("%s is kept exactly when a choice is used", v)
		}
	}
}
