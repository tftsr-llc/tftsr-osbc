// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"strings"
	"testing"
	"time"
)

func restoredVars(t *testing.T, p Plan, trunk string, extra map[string]string) map[string]string {
	t.Helper()
	c := &Call{CallID: "x", Vars: map[string]string{"ckey": "k", "trunk_id": trunk, "trunk_dyn": "0"}}
	for k, v := range extra {
		c.Vars[k] = v
	}
	tb, err := parseTable(p.build([]*Call{c})[fileVars])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range tb.rows {
		out[r[3]] = strings.TrimSuffix(r[4], "\x00")
	}
	return out
}

// The address a call was sent to is not asked about again when the trunk still sends there, whatever its sources are; one that was taken out of the trunk is.
func TestADestinationThatIsStillConfiguredIsNotDoubted(t *testing.T) {
	const x, alt = "sip:192.0.2.10:5060", "sip:192.0.2.11:5060"
	sources := func(dests ...string) Plan {
		p := plan
		p.All = []Configured{{Name: "t", Dests: dests}}
		return p
	}
	learned := func(dests ...string) Plan {
		p := plan
		p.All = []Configured{{Name: "t", Learned: true, Dests: dests}}
		return p
	}
	before := func(p Plan, dests ...string) Plan {
		p.before = map[string][]string{"t": dests}
		return p
	}
	for name, c := range map[string]struct {
		p          Plan
		to, dyn    string
		dest, was  string
		trustedDyn string
	}{
		"its address, not among its sources":       {before(sources("192.0.2.10"), "192.0.2.10"), x, "", "ok", "192.0.2.10", ""},
		"an alternate that stays":                  {before(sources("192.0.2.10", "192.0.2.11"), "192.0.2.10", "192.0.2.11"), alt, "", "ok", "192.0.2.11", ""},
		"an alternate that was taken out":          {before(sources("192.0.2.10"), "192.0.2.10", "192.0.2.11"), alt, "", "gone", "192.0.2.11", ""},
		"a host name that stays":                   {before(sources("pbx.example"), "pbx.example"), x, "", "ok", "192.0.2.10", ""},
		"a host name that was changed":             {before(sources("new.example"), "pbx.example"), x, "", "gone", "192.0.2.10", ""},
		"nothing is known of the start before":     {sources("pbx.example"), x, "", "ok", "192.0.2.10", ""},
		"an address replaced by a name":            {before(learned("new.example"), "192.0.2.10"), x, "", "gone", "192.0.2.10", ""},
		"a learned trunk that stays":               {before(learned("pbx.example"), "pbx.example"), x, "192.0.2.50", "ok", "", "192.0.2.50"},
		"a learned trunk with another name":        {before(learned("new.example"), "pbx.example"), x, "192.0.2.50", "gone", "192.0.2.50", "192.0.2.50"},
		"sent to a name that stays":                {before(sources("node.example"), "node.example"), "sip:node.example:5070", "", "ok", "", ""},
		"sent to a name that was taken out":        {before(sources("192.0.2.10"), "192.0.2.10", "node.example"), "sip:node.example:5070", "", "gone", "", ""},
		"a trunk that is gone, sent to a name":     {before(sources(), "node.example"), "sip:node.example:5070", "", "gone", "", ""},
		"a trunk that is gone, sent to an address": {before(sources(), "192.0.2.10"), x, "", "gone", "192.0.2.10", ""},
		// removed at one restart and added again, with a host name, at the next: the name says nothing about where this call was sent
		"a trunk the start before did not have": {func() Plan {
			p := sources("pbx.example")
			p.before = map[string][]string{"another": {"pbx.example"}}
			return p
		}(), x, "", "gone", "192.0.2.10", ""},
	} {
		t.Run(name, func(t *testing.T) {
			extra := map[string]string{"to_trunk": c.to}
			if c.dyn != "" {
				extra["trunk_dyn"], extra["trunk_ip"] = "1", c.dyn
			}
			trunk := "t"
			if strings.HasPrefix(name, "a trunk that is gone") {
				trunk = "other"
				c.p.before = map[string][]string{"other": c.p.before["t"]}
			}
			got := restoredVars(t, c.p, trunk, extra)
			if got["kdest"] != c.dest || got["was_ip"] != c.was {
				t.Errorf("kdest %q was_ip %q: %v", got["kdest"], got["was_ip"], got)
			}
			if c.trustedDyn != "" && got["trunk_ip"] != c.trustedDyn && got["was_ip"] != c.trustedDyn {
				t.Errorf("the address that answered is forgotten: %v", got)
			}
		})
	}
}

// Once taken out, a destination stays so at the restarts after it, when nobody knows any more that it was ever configured.
func TestADestinationThatWasTakenOutStaysSo(t *testing.T) {
	p := plan
	p.All = []Configured{{Name: "t", Learned: true, Dests: []string{"new.example"}}}
	p.before = map[string][]string{"t": {"new.example"}}
	got := restoredVars(t, p, "t", map[string]string{"to_trunk": "sip:192.0.2.10:5060", "trunk_dyn": "1", "trunk_ip": "192.0.2.50", "kdest": "gone", "was_ip": "192.0.2.50"})
	if got["kdest"] != "gone" || got["was_ip"] != "192.0.2.50" {
		t.Errorf("%v", got)
	}
}

// What the trunks sent to under the configuration the calls were set up with is remembered from one start to the next, also over a start that failed.
func TestTheDestinationsOfTheStartBeforeAreRemembered(t *testing.T) {
	old, neu := plan, plan
	old.All = []Configured{{Name: "carrier-a", Dests: []string{"pbx.example"}}}
	neu.All = []Configured{{Name: "carrier-a", Dests: []string{"other.example"}}}
	f := newFixture(t)
	var given map[string][]string
	f.build = func(p Plan, c []*Call) map[string][]byte {
		if c != nil {
			given = p.before
		}
		return p.build(c)
	}
	start := func(p Plan, confirm bool) {
		t.Helper()
		f.now = f.now.Add(time.Second)
		f.save(0)
		given = nil
		r, err := f.Restore(t.Context(), p, false)
		if err == nil && confirm {
			err = f.Confirm(f.Started())
		}
		if err != nil || r.Calls != 2 {
			t.Fatalf("%+v %v", r, err)
		}
	}
	start(old, true)
	start(neu, false) // does not come up
	if got := given["carrier-a"]; len(got) != 1 || got[0] != "pbx.example" {
		t.Errorf("before the start of the new configuration: %v", given)
	}
	start(old, true)
	if got := given["carrier-a"]; len(got) != 1 || got[0] != "pbx.example" {
		t.Errorf("after one that was not confirmed: %v", given)
	}
}
