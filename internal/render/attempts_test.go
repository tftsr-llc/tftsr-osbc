// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const attemptCount = "$var(sk) = \"call_attempts\";\n\troute(STAT_INC);\n"

// A call attempt is counted once, in every configuration: after a stranger, a request inside a dialog and a retransmission have left route[FLOOD], and
// before anything there can refuse a trusted source's call.
func TestACallAttemptIsCountedOnceBeforeAnyLimit(t *testing.T) {
	bare := emergencyConfig()
	bare.Emergency = nil
	capped := emergencyConfig()
	capped.Trunks[0].MaxCalls, capped.Trunks[0].MaxCPS = 3, 2
	for name, c := range map[string]config.Config{"no emergency class": bare, "an emergency class": emergencyConfig(), "limits on a trunk": capped} {
		f, err := KamailioFor(c, nenaLicense())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		all := f["kamailio.cfg"] + f["routes.cfg"]
		if n := strings.Count(all, "call_attempts\";"); n != 1 {
			t.Fatalf("%s: counted in %d places", name, n)
		}
		start := strings.Index(all, "\nroute[FLOOD] {")
		end := start + strings.Index(all[start:], "\n}\n")
		flood := all[start:end]
		at := strings.Index(flood, attemptCount)
		if at < 0 {
			t.Fatalf("%s: not counted in route[FLOOD]", name)
		}
		for _, before := range []string{"if (has_totag()) {", `sl_send_reply("403", "Forbidden");`, `if (!is_method("INVITE")) {`, "t_lookup_request() > 0", "$sht(calls=>$var(fk)) == $via0(branch)"} {
			if i := strings.LastIndex(flood, before); i < 0 || i > at {
				t.Errorf("%s: %q must come before the count", name, before)
			}
		}
		if i := strings.Index(flood, `sl_send_reply("503"`); i < at {
			t.Errorf("%s: a call that a limit refuses is an attempt too", name)
		}
		// the statements of the count hold no way out: whatever the counter does, the call goes on
		inc := all[strings.Index(all, "\nroute[STAT_INC] {"):]
		inc = inc[:strings.Index(inc, "\n}\n")]
		for _, bad := range []string{"exit", "drop", "return", "sl_send_reply"} {
			if strings.Contains(inc, bad) {
				t.Errorf("%s: route[STAT_INC] has %q", name, bad)
			}
		}
	}
}

// The counter is there from the start of the service: no call yet is 0 calls, not an unknown number.
func TestTheCallAttemptCounterStartsAtZero(t *testing.T) {
	f, err := KamailioFor(emergencyConfig(), nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	all := f["kamailio.cfg"] + f["routes.cfg"]
	if !strings.Contains(all, "event_route[htable:mod-init] {\n\t$sht(stats=>call_attempts) = 0;\n") || strings.Count(all, "event_route[htable:mod-init]") != 1 {
		t.Error("the counter is not set to 0 at the start, or the event route is there twice")
	}
}
