// SPDX-License-Identifier: AGPL-3.0-only

package pen

import "testing"

// The number is the one IANA gave TFTSR (https://www.iana.org/assignments/enterprise-numbers/). Managers and log servers of customers know the product by it: it never changes.
func TestTheNumberIsTheOneOfTFTSR(t *testing.T) {
	if Number != "68265" || OID != "1.3.6.1.4.1.68265" || !Registered() {
		t.Errorf("%s %s registered %v", Number, OID, Registered())
	}
}
