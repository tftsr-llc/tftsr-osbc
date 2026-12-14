// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// The copies of an emergency call to the logging service (docs/I3-LOGGING.md), as the script is written; the running SBC is in i3copy_integration_test.go.
func TestI3CopiesInTheScript(t *testing.T) {
	feed := func(c *config.Config) {
		c.Capture = &config.Capture{Feeds: []config.CaptureFeed{{Name: "ops", Type: config.CaptureTypeHEP, Address: "192.0.2.9:9060", Transport: config.CaptureUDP, InsecurePlaintext: true, SIP: true}}}
	}
	lost := func(c *config.Config) {
		l := lostRenderConfig()
		c.LoST, c.Trunks = l.LoST, l.Trunks
	}
	ent := licenseWith(license.FeatureNENA, license.FeatureLoST)
	for name, changes := range map[string][]func(*config.Config){"alone": nil, "with lost": {lost}, "with a feed": {feed}, "with both": {lost, feed}} {
		c := i3RenderConfig()
		for _, f := range changes {
			f(&c)
		}
		files, err := KamailioFor(c, ent)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		k := files["kamailio.cfg"]
		for text, n := range map[string]int{
			`loadmodule "siptrace.so"`: 1, `"hep_version", 3`: 1, `"hep_mode_on", 1`: 1,
			"event_route[core:pre-routing] {": 1, "onsend_route {": 1, "route(I3_RX);": 1, "route(I3_TX);": 1,
		} {
			if got := strings.Count(k, text); got != n {
				t.Errorf("%s: %q is there %d times, want %d", name, text, got, n)
			}
		}
		// the mark is made by the script from its own identifiers, and the Call-ID comes last (the decoder takes the rest as the Call-ID)
		send := routeText(t, k, "I3_SEND")
		if !strings.Contains(send, `$var(i3corr) = "i3|" + $var(i3dir) + "|" + $(var(i3v){s.select,1, }) + "|" + $(var(i3v){s.select,2, }) + "|" + $var(i3ci);`) {
			t.Errorf("%s: the mark is not built as expected:\n%s", name, send)
		}
		if !strings.Contains(send, "sip:127.0.0.1:8097;transport=udp") {
			t.Errorf("%s: the copy does not go to the logging service", name)
		}
	}
	// an entry is made once the call is admitted, and soon goes when it ends
	f, err := KamailioFor(i3RenderConfig(), ent)
	if err != nil {
		t.Fatal(err)
	}
	k := f["kamailio.cfg"]
	if strings.Contains(routeText(t, k, "I3_IDS"), "I3_START") || strings.Index(k, "route(I3_START);") < strings.Index(k, "if (!dlg_manage())") {
		t.Error("the entry is made before the call is admitted")
	}
	for _, ev := range []string{"event_route[dialog:end] {", "event_route[dialog:failed] {"} {
		i := strings.Index(k, ev)
		if i < 0 || !strings.Contains(k[i:i+strings.Index(k[i:], "\n}")], "route(I3_END);") {
			t.Errorf("%s does not end the record", ev)
		}
	}
	if once := routeText(t, k, "I3_END_ONCE"); !strings.Contains(once, "$shtex(i3call=>$var(i3key))") {
		t.Errorf("the end does not shorten the entry:\n%s", once)
	}
	plain, err := KamailioFor(emergencyConfig(), ent)
	if err != nil {
		t.Fatal(err)
	}
	if k := plain["kamailio.cfg"]; strings.Contains(k, "I3_") || strings.Contains(k, "siptrace") {
		t.Error("a configuration without the section copies")
	}
}
