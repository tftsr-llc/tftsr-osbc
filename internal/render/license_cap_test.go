// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// The license's number of calls is part of the configuration: it holds from the first call after a start, before the license publisher has
// said anything.
func TestTheLicensedNumberOfCallsIsRendered(t *testing.T) {
	big, unlimited, none := license.Free(), license.Free(), license.Free()
	big.MaxSessions = 6000
	unlimited.Unlimited, unlimited.MaxSessions = true, license.UnlimitedSessions
	none.MaxSessions = 0 // not a license that was made: it is not "no bound"
	for name, tc := range map[string]struct {
		ent  license.Entitlements
		want string
	}{
		"free": {license.Free(), "5"}, "6000": {big, "6000"}, "unlimited": {unlimited, "0"}, "nothing said": {none, "5"},
	} {
		f, err := KamailioFor(base(), tc.ent)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"$var(licap) = " + tc.want + ";\n", `set_dlg_profile("licensed");`, `"profiles_no_value", "licensed`} {
			if !strings.Contains(f["kamailio.cfg"], want) {
				t.Errorf("%s: %q not rendered", name, want)
			}
		}
	}
}
