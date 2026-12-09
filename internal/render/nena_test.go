// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The NENA preservation guarantee (docs/EMERGENCY.md) in the rendered script: the script edits no header but the ones it owns, and the only header it
// removes that the guarantee covers is the redirect block's, which is the stated exception. The live checks are in nena_integration_test.go.

// nenaGuarded are the headers the guarantee names; the script must never touch one of them (the 3xx block below is the one stated exception).
var nenaGuarded = []string{
	"Call-Info", "Geolocation", "Geolocation-Routing", "Geolocation-Error", "P-Asserted-Identity", "P-Preferred-Identity", "History-Info",
	"Resource-Priority", "Priority", "Content-Type", "Content-ID", "Content-Disposition", "Subject", "Reason", "Accept", "Supported",
}

// headerEdits returns the header names that a script statement removes, adds or rewrites, with the statement.
func headerEdits(script string) map[string][]string {
	out := map[string][]string{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`\b(remove_hf|remove_hf_re|append_hf|insert_hf|subst_hf|append_hf_value|remove_hf_glob|is_present_hf_re)\(\s*"([^"]*)"`),
		regexp.MustCompile(`\$(hdr|hdrc)\(([A-Za-z0-9_-]+)\)\s*=[^=~]`),
	} {
		for _, m := range re.FindAllStringSubmatch(script, -1) {
			if m[1] == "is_present_hf_re" {
				continue
			}
			name := m[2]
			if i := strings.IndexAny(name, ": "); i > 0 {
				name = name[:i]
			}
			out[strings.ToLower(name)] = append(out[strings.ToLower(name)], m[1])
		}
	}
	return out
}

func TestTheScriptEditsNoNENAHeaderAndOnlyTheHeadersItOwn(t *testing.T) {
	cfgs := map[string]config.Config{"base": base()}
	blocked := base()
	blocked.Trunks[0].Redirects = config.RedirectsBlock
	cfgs["blocked redirects"] = blocked
	em := base()
	em.Emergency = &config.Emergency{Numbers: []string{"911"}}
	cfgs["emergency"] = em
	// what the script may edit: the headers of its own (Route is consumed by loose routing, Content-Length is made to fit the body), and the three the
	// redirect block removes from a refused 3xx
	owned := map[string]bool{"route": true, "content-length": true, "contact": true, "diversion": true, "history-info": true}
	for name, c := range cfgs {
		f, err := KamailioFor(c, nenaLicense())
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for file := range f {
			names = append(names, file)
		}
		sort.Strings(names)
		for _, file := range names {
			for h, how := range headerEdits(f[file]) {
				if !owned[h] {
					t.Errorf("%s: %s edits the header %s (%v): add it to the guarantee in docs/EMERGENCY.md, and to this test, or take the edit out", name, file, h, how)
				}
				for _, g := range nenaGuarded {
					if strings.EqualFold(g, h) && (h != "history-info" || file != "kamailio.cfg") {
						t.Errorf("%s: %s edits the guarded header %s (%v)", name, file, h, how)
					}
				}
			}
		}
	}
}

// Mutation: the scan does see an edit of a guarded header, in each form the script language has for one.
func TestTheHeaderEditScanSeesEachFormOfEdit(t *testing.T) {
	for _, stmt := range []string{
		`remove_hf("Call-Info");`, `remove_hf("geolocation");`, `append_hf("Geolocation-Routing: no\r\n");`, `insert_hf("Priority: normal\r\n");`,
		`remove_hf_re("^(Call-Info|Geolocation)$");`, `$hdr(Call-Info) = "x";`, `$hdr(P-Asserted-Identity) = $null;`,
	} {
		if len(headerEdits("route[X] {\n\t"+stmt+"\n}")) == 0 {
			t.Errorf("the scan did not see %s", stmt)
		}
	}
	if got := headerEdits(`if ($hdr(Call-Info) == "x") { remove_hf("Route"); } $var(a) = $hdr(Priority);`); len(got) != 1 || got["route"] == nil {
		t.Errorf("a read or a comparison was taken for an edit: %v", got)
	}
}

// The one exception to the guarantee for a header it names: a 3xx a trunk is not allowed to send loses its redirect headers (the caller is not told where
// to go instead). Pinned here so that the exception cannot widen: History-Info goes with the Contact and Diversion of a blocked 3xx, in the reply route
// that the block's condition guards, and nowhere else.
func TestTheHistoryInfoThatIsRemovedIsOnlyThatOfABlockedRedirect(t *testing.T) {
	f, err := KamailioFor(base(), nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	cfg := f["kamailio.cfg"]
	if n := strings.Count(cfg, `remove_hf("History-Info")`); n != 1 {
		t.Fatalf("remove_hf(History-Info) appears %d times, want the one in the blocked redirect", n)
	}
	i := strings.Index(cfg, `remove_hf("History-Info")`)
	guard := cfg[strings.LastIndex(cfg[:i], "if (status =~ \"^3\""):i]
	if !strings.Contains(guard, `status =~ "^3"`) {
		t.Errorf("the History-Info removal is not inside the 3xx condition: %q", guard)
	}
	if !strings.Contains(guard, `remove_hf("Contact")`) || !strings.Contains(guard, `remove_hf("Diversion")`) {
		t.Errorf("the 3xx block no longer removes Contact and Diversion with it: %q", guard)
	}
}
