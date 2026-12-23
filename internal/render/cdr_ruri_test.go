// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"
)

// The routes of the record that run before the flood limits and the sanity check read the Request-URI as text. $rU parses it, and Kamailio logs an ERROR for one it
// cannot parse: any address, a banned one too, could then write a log line with every packet.
func TestTheRecordReadsTheRequestURIWithoutParsingIt(t *testing.T) {
	f := mustRender(t, base())
	// re.subst has a buffer of 8 kB, and logs an ERROR for a longer text
	if r := cdrRoute(t, f, "CDR_RUSER"); strings.Contains(r, "re.subst") {
		t.Errorf("a long Request-URI writes an ERROR:\n%s", r)
	}
	for _, name := range []string{"CDR_ENTRY", "CDR_HEAD", "CDR_RUSER"} {
		r := cdrRoute(t, f, name)
		if strings.Contains(r, "$rU") {
			t.Errorf("route[%s] parses the Request-URI:\n%s", name, r)
		}
		if name == "CDR_RUSER" && !strings.Contains(r, `=~ "^tel:[^;@][^@]*$"`) {
			t.Errorf("a tel URI with an @ in it dials what follows it, and is kept whole:\n%s", r)
		}
		if name != "CDR_RUSER" && !strings.Contains(r, "route(CDR_RUSER);") {
			t.Errorf("route[%s] does not read the number called:\n%s", name, r)
		}
	}
}
