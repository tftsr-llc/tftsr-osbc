// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The default must not change what the relay is told: every kind of call that works keeps working.
func TestMediaSourceAnyLeavesTheScriptAsItWas(t *testing.T) {
	before := mustRender(t, base())["kamailio.cfg"]
	c := base()
	for i := range c.Trunks {
		c.Trunks[i].MediaSource = config.MediaSourceAny
	}
	c.Security.MediaSource = config.MediaSourceAny
	if got := mustRender(t, c)["kamailio.cfg"]; got != before {
		t.Error("media_source any changed the script")
	}
	for _, w := range []string{"strict-source", "endpoint-learning", "media-handover", "asymmetric"} {
		if strings.Contains(before, w) {
			t.Errorf("the default script has %s", w)
		}
	}
}

// The words of a side go with every description that comes from that side, and with none that comes from the other.
func TestTheWordsOfASideGoWithWhatThatSideSends(t *testing.T) {
	c := base()
	c.Trunks[0].MediaSource = config.MediaSourceSignalled
	files := mustRender(t, c)
	k := files["kamailio.cfg"] + files["routes.cfg"]
	block := between(k, `if ($var(rt) =~ "^`+c.Trunks[0].Name+`$") {`, "\n\t}\n")
	if !strings.Contains(block, `$var(tsrc) = "endpoint-learning-off strict-source";`) {
		t.Errorf("the trunk does not set its words:\n%s", block)
	}
	if !strings.Contains(between(k, "route[DISPATCH] {", "# trunk "), `$var(tsrc) = "";`) {
		t.Error("the words of the last call are not cleared")
	}
	req := between(k, "route[RELAY] {", "\n}\n")
	if i, j := strings.Index(req, "$var(rtpflags) = $var(rtpflags) + \" \" + $var(msrc);"), strings.Index(req, `rtpengine_manage("$var(rtpflags)")`); i < 0 || j < i {
		t.Error("a request does not carry the words")
	}
	for _, want := range []string{"$dlg_var(tsrc)", "$dlg_var(csrc)"} {
		if !strings.Contains(req, want) {
			t.Errorf("route[RELAY] lacks %s", want)
		}
	}
	rep := between(k, "onreply_route[MEDIA_REPLY] {", "\n}\n")
	if i, j := strings.Index(rep, "$var(rf) = $var(rf) + \" \" + $var(msrc);"), strings.Index(rep, `rtpengine_manage("$var(rf)")`); i < 0 || j < i {
		t.Error("a reply does not carry the words")
	}
}

// A call that comes in is known by its address: a trunk's own choice, else the one for the other callers.
func TestTheCallersWordsAreThoseOfTheTrunkItComesFrom(t *testing.T) {
	c := base()
	c.Trunks = c.Trunks[:1]
	c.Trunks[0].Host, c.Trunks[0].Sources = "203.0.113.5", []string{"203.0.113.6"}
	c.Trunks[0].MediaSource, c.Security.MediaSource = config.MediaSourceLearned, config.MediaSourceFollow
	c.Routes = c.Routes[:0]
	r := between(mustRender(t, c)["routes.cfg"], "route[MEDIA_CALLER] {", "\n}\n")
	other, own := strings.Index(r, `$var(csrc) = "media-handover";`), strings.Index(r, `$var(csrc) = "strict-source";`)
	if other < 0 || own < other || !strings.Contains(r, "203.0.113.6") {
		t.Errorf("got\n%s", r)
	}
	// a trunk with any keeps any, whatever is chosen for the others
	c.Trunks[0].MediaSource = ""
	r = between(mustRender(t, c)["routes.cfg"], "route[MEDIA_CALLER] {", "\n}\n")
	if !strings.Contains(r, `$var(csrc) = "";`) || !strings.Contains(r, "203.0.113.6") {
		t.Errorf("a trunk without a choice gets that of the others:\n%s", r)
	}
}

func mediaLines(t *testing.T, c config.Config) string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(firewall(t, c), "\n") {
		if strings.Contains(l, "16384-65535") {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return strings.Join(out, "\n")
}

func TestTheMediaPortsOpenToTheKnownNetworksWhenAllAreKnown(t *testing.T) {
	c := nicConfig()
	before := mediaLines(t, c)
	if before == "" || strings.Contains(before, "saddr") {
		t.Fatalf("the default: %q", before)
	}
	for i := range c.Trunks {
		c.Trunks[i].MediaNetworks = []string{"203.0.113.0/24"}
	}
	c.Security.AllowedSources, c.Security.MediaNetworks = []string{"198.51.100.0/24"}, nil
	if got := mediaLines(t, c); got != before {
		t.Errorf("with callers of unknown networks: %q, want %q", got, before)
	}
	c.Security.MediaNetworks = []string{"198.51.100.0/24", "198.51.100.9"}
	got := mediaLines(t, c)
	if !strings.Contains(got, "ip saddr { 198.51.100.0/24, 203.0.113.0/24 } ip daddr") || strings.Contains(got, "198.51.100.9") {
		t.Errorf("limited: %q", got)
	}
	c.Trunks[0].MediaNetworks = nil
	if got := mediaLines(t, c); got != before {
		t.Errorf("with a trunk of unknown networks: %q, want %q", got, before)
	}
}

// A call that moves on to another trunk takes its words: those of the first would silence a trunk they do not fit.
func TestACallThatMovesOnTakesTheWordsOfItsNewTrunk(t *testing.T) {
	c := base()
	one, two := c.Trunks[0], c.Trunks[0]
	two.Name, two.Host, two.MediaSource = "second", "203.0.113.99", config.MediaSourceSignalled
	c.Trunks, c.Routes = []config.Trunk{one, two}, nil
	c.Routing = []config.RoutingRule{{Name: "us", Prefix: "1555", To: []string{one.Name, two.Name}}}
	files := mustRender(t, c)
	move := between(files["kamailio.cfg"]+files["routes.cfg"], "route[ROUTE_MOVE] {", "\n}\n")
	if !strings.Contains(move, "$dlg_var(tsrc) = $var(tsrc);") {
		t.Errorf("the move keeps the words of the first trunk:\n%s", move)
	}
}
