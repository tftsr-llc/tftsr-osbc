// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"
)

func TestSingleAddress(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1/32": "192.0.2.1", "192.0.2.0/24": "192.0.2.0/24", "2001:db8::1/128": "2001:db8::1", "2001:db8::/32": "2001:db8::/32", "10.0.0.0/8": "10.0.0.0/8",
	} {
		if got := singleAddress(in); got != want {
			t.Errorf("singleAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

// An allowed IPv6 /32 used to be written as its network address alone.
func TestAnAllowedIPv6SlashThirtyTwoStaysARange(t *testing.T) {
	c := baseV6()
	c.Security.AllowedSources = []string{"2001:db8::/32"}
	f := mustRender(t, c)
	if !strings.Contains(routeBody(t, f, "SRC_TRUSTED"), `is_in_subnet($si, "2001:db8::/32")`) || strings.Contains(f["routes.cfg"], "$sht(trusted=>2001:db8::)") {
		t.Errorf("the range is not a range:\n%s", routeBody(t, f, "SRC_TRUSTED"))
	}
}
