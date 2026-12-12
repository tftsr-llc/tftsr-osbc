// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"strings"
	"testing"
)

// The signalling service reads its TLS files through /etc/osbc, which is root's and the group kamailio's; systemd-tmpfiles resets the mode at every boot, so a mode
// that closes it to kamailio breaks every TLS listener after a restart. The folder of the capture passwords is read by osbc-apply (root) only.
func TestTheTmpfilesKeepEtcOsbcOpenToKamailioAndTheCapturePasswordsClosed(t *testing.T) {
	b, err := os.ReadFile("../sbc/osbc-tmpfiles.conf")
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 5 && f[0] == "d" {
			lines[f[1]] = strings.Join(f[2:5], " ")
		}
	}
	if got := lines["/etc/osbc"]; got != "0710 root kamailio" {
		t.Errorf("/etc/osbc is %q, want 0710 root kamailio (kamailio reads /etc/osbc/tls)", got)
	}
	if got := lines["/etc/osbc-capture"]; got != "0700 root root" {
		t.Errorf("/etc/osbc-capture is %q, want 0700 root root", got)
	}
}
