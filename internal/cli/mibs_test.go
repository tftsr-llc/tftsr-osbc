// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
)

func TestAMIBIsPrintedAsTheFileItIs(t *testing.T) {
	e := newEnv(t)
	e.user("vera", auth.RoleViewer)
	s, out, errb := e.shell(pw + " two")
	run(t, s, "login vera")
	out.Reset()
	run(t, s, "show mib "+mib.Alarm)
	if want, _ := mib.Text(mib.Alarm, ""); out.String() != want {
		t.Errorf("%.200q %s", out.String(), errb.String())
	}
	out.Reset()
	run(t, s, "show mib")
	if !strings.Contains(out.String(), mib.Alarm+": ") {
		t.Errorf("%q", out.String())
	}
	for _, bad := range []string{"show mib a b c", "show mib IF-MIB", "show mib " + mib.Alarm + " nms"} {
		if err := s.Exec(t.Context(), bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}
