// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// A 3xx answer to a call is a final reply that makes the branch fail, so it reaches failure_route[MEDIA_FAIL]: for a trunk whose policy
// is block (the default) it is replaced by a 502 that carries no Contact, after the call's slot and media are released.
func TestARedirectFromABlockingTrunkIsReplacedByA502(t *testing.T) {
	f := mustRender(t, base())
	fail := between(f["kamailio.cfg"], "failure_route[MEDIA_FAIL] {", "\n}\n")
	for _, want := range []string{`t_check_status("3[0-9][0-9]")`, `t_reply("502", "Bad Gateway")`, "$T_rpl($si)", "$dlg_var(trunk_id)"} {
		if !strings.Contains(fail, want) {
			t.Errorf("the failure route lacks %q:\n%s", want, fail)
		}
	}
	// the cleanup comes first: the reply must not skip it
	if i, j := strings.Index(fail, "rtpengine_delete()"), strings.Index(fail, `t_reply("502"`); i < 0 || j < i {
		t.Errorf("the 502 must come after the cleanup:\n%s", fail)
	}
}

// The block fails closed: with no trunk passing redirects there is no test on the trunk at all (a missing value cannot let a 3xx
// through), and with some passing, the condition names the trunks that pass and blocks the rest.
func TestTheRedirectBlockFailsClosed(t *testing.T) {
	fail := func(c config.Config) string {
		return between(mustRender(t, c)["kamailio.cfg"], "failure_route[MEDIA_FAIL] {", "\n}\n")
	}
	if got := fail(base()); !strings.Contains(got, `if (t_check_status("3[0-9][0-9]") && (1)) {`) || strings.Contains(got, "$dlg_var(trunk_id) ==") {
		t.Errorf("with every trunk blocking, the 3xx check must not depend on the trunk:\n%s", got)
	}
	c := base()
	c.Trunks[1].Redirects = "pass"
	got := fail(c)
	if !strings.Contains(got, `!($dlg_var(trunk_id) == "pbx")`) || strings.Contains(got, `"carrier-a"`) {
		t.Errorf("only the passing trunk should be named, and everything else blocked:\n%s", got)
	}
	c.Trunks[0].Redirects = "pass"
	if strings.Contains(fail(c), `t_reply("502"`) {
		t.Error("with every trunk passing redirects nothing should be blocked")
	}
}

// A 3xx to a later request in the call (a re-INVITE, an UPDATE) is not the call's answer, so the failure route never sees it: the reply
// route takes the Contact and the history headers off it for a blocking trunk.
func TestA3xxToALaterRequestLosesItsContactAndHistory(t *testing.T) {
	k := mustRender(t, base())["kamailio.cfg"]
	r := between(k, "onreply_route[MEDIA_REPLY] {", "\n}\n")
	for _, want := range []string{`status =~ "^3"`, `remove_hf("Contact")`, `remove_hf("Diversion")`, `remove_hf("History-Info")`} {
		if !strings.Contains(r, want) {
			t.Errorf("the reply route lacks %q", want)
		}
	}
}

// A failed t_reply is not silent.
func TestAFailedRefusalOfARedirectIsLogged(t *testing.T) {
	fail := between(mustRender(t, base())["kamailio.cfg"], "failure_route[MEDIA_FAIL] {", "\n}\n")
	if !strings.Contains(fail, `if (!t_reply("502", "Bad Gateway")) {`) {
		t.Errorf("the result of t_reply is not checked:\n%s", fail)
	}
}
