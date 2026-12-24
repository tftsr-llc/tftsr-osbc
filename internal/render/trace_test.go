// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

// The hooks of the trace are always there, once each, whatever else copies messages.
func TestTheTraceIsInEveryScriptOnce(t *testing.T) {
	ent := licenseWith(license.FeatureNENA, license.FeatureLoST)
	feed := func(c *config.Config) {
		c.Capture = &config.Capture{Feeds: []config.CaptureFeed{{Name: "ops", Type: config.CaptureTypeHEP, Address: "192.0.2.9:9060", Transport: config.CaptureUDP, InsecurePlaintext: true, SIP: true}}}
	}
	lost := func(c *config.Config) { l := lostRenderConfig(); c.LoST, c.Trunks = l.LoST, l.Trunks }
	i3 := i3RenderConfig()
	all := i3RenderConfig()
	feed(&all)
	lost(&all)
	withFeed, withLost := i3RenderConfig(), i3RenderConfig()
	withFeed.I3Logging, withLost.I3Logging = nil, nil
	feed(&withFeed)
	lost(&withLost)
	for name, c := range map[string]config.Config{"plain": base(), "i3": i3, "feed": withFeed, "lost": withLost, "all": all} {
		f, err := KamailioFor(c, ent)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		k := f["kamailio.cfg"]
		for _, w := range []string{"event_route[core:pre-routing] {", "onsend_route {", "event_route[sl:local-response] {\n\troute(TRACE_TX);\n}", "onsend_route {\n", "route(TRACE_RX);", `loadmodule "mqueue.so"`, `"name=trace;size=512;"`, "onsend_route_reply=yes"} {
			if n := strings.Count(k, w); n != 1 {
				t.Errorf("%s: %q is there %d times", name, w, n)
			}
		}
	}
}

// With no trace a message costs one look at the table, before anything else is done for it.
func TestAMessageCostsOneLookWhenNoTraceRuns(t *testing.T) {
	f, err := Kamailio(base())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"TRACE_RX", "TRACE_TX"} {
		first := strings.TrimSpace(cdrRoute(t, f, r))
		if !strings.HasPrefix(first, "if ($sht(trace=>until) == $null || $sht(trace=>until) <= $TV(s)) {\n\t\treturn;\n\t}") {
			t.Errorf("%s begins with:\n%s", r, first[:min(200, len(first))])
		}
	}
}

func TestTheTraceKnowsTheAddressesOfTheTrunks(t *testing.T) {
	c := base()
	f, err := Kamailio(c)
	if err != nil {
		t.Fatal(err)
	}
	body := cdrRoute(t, f, "TRACE_TRUNK")
	n := 0
	for _, tr := range c.Trunks {
		for _, ip := range sourcesOf(tr) {
			n++
			if !strings.Contains(body, `if ($var(tra) == "`+ip+`" && $sht(trace=>value) == "`+tr.Name+`") {`) {
				t.Errorf("no %s of %s in:\n%s", ip, tr.Name, body)
			}
		}
	}
	if n == 0 {
		t.Fatal("the configuration has no trunk address: the test says nothing")
	}
}

// The parameters of a user part are not digits of its number: a trace for 911 finds "911;phone-context=+1".
func TestATraceForANumberReadsItWithoutParameters(t *testing.T) {
	r := routeOf(mustRender(t, base())["kamailio.cfg"], "TRACE_DIGITS")
	cut := strings.Index(r, "\tif ($var(trd) =~ \";\") {\n\t\t$var(trd) = $(var(trd){s.select,0,;});\n\t}\n")
	if cut < 0 || cut > strings.Index(r, "{s.numeric}") {
		t.Errorf("the digits are taken with those of the parameters:\n%s", r)
	}
}

func TestTheLimitsOfTheScriptAreThoseOfTheTrace(t *testing.T) {
	f, err := Kamailio(base())
	if err != nil {
		t.Fatal(err)
	}
	if put := cdrRoute(t, f, "TRACE_PUT"); !strings.Contains(put, "$ml > 16384") || trace.DefaultLimits.Message != 16384 || !strings.Contains(put, "$mq_size(trace) >= 512") {
		t.Errorf("the size or the queue:\n%s", put)
	}
	if m := cdrRoute(t, f, "TRACE_MATCH"); !strings.Contains(m, "> 200") || trace.DefaultLimits.Calls != 200 {
		t.Errorf("the calls:\n%s", m)
	}
}

// The trace looks and copies: it never changes, answers or stops a message.
func TestTheTraceNeverTouchesTheMessage(t *testing.T) {
	f, err := Kamailio(base())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"TRACE_RX", "TRACE_TX", "TRACE_MATCH", "TRACE_TRUNK", "TRACE_PUT"} {
		b := cdrRoute(t, f, r)
		for _, w := range []string{"exit;", "drop;", "sl_send_reply", "$mb =", "$ru =", "$du =", "remove_", "append_", "subst", "$avp", "$dlg", "setflag"} {
			if strings.Contains(b, w) {
				t.Errorf("%s has %q", r, w)
			}
		}
	}
}
