// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
)

// Every MIB module is in the package and on the medium, and the checks of a release refuse the enterprise number of the documentation.
func TestTheMIBModulesReachTheCustomer(t *testing.T) {
	c := imageText(t)
	for _, m := range mib.Modules() {
		if want := "COPY docs/" + m.File() + " /usr/share/osbc/mibs/" + m.File(); !strings.Contains(c, want) {
			t.Errorf("the image lacks %q", want)
		}
	}
	cf := readFile(t, "../sbc/Containerfile")
	for _, m := range mib.Modules() {
		if !regexp.MustCompile(`(?m)^COPY .*\bdocs/` + m.File() + `\b.* /build/tree/docs/$`).MatchString(cf) {
			t.Errorf("packaging/sbc/Containerfile does not give %s to the package", m.File())
		}
	}
	iso := readFile(t, "../iso/build.sh")
	if !strings.Contains(iso, `go run ./cmd/osbc-snmp mibs -dir "$out/medium/mibs" ${SIGN_VAULT_KEY:+-release}`) || !strings.Contains(iso, `-e "OSBC_DOCUMENTATION_NUMBER=$documentation_number"`) {
		t.Error("the medium has no MIB modules, or a release of it is not refused with the documentation number")
	}
	chk := readFile(t, "check-appliance.sh")
	for _, want := range []string{`" product_mibs`, `" product_enterprise_number`, `enterprises[[:space:]]+32473`} {
		if !strings.Contains(chk, want) {
			t.Errorf("check-appliance.sh lacks %s", want)
		}
	}
}
