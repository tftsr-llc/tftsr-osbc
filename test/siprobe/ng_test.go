// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

// The relay's own ports are in the same answer as the addresses media is sent to, and may be any of 16384 to 57343: only the latter says
// where a call's media goes.
func TestOnlyAnAddressMediaIsSentToCountsAsItsPort(t *testing.T) {
	const own = "d7:streamsld10:local porti40002e8:endpointd7:address7:1.2.3.45:porti30000eee"
	if sendsTo(own, "40002") {
		t.Error("the relay's own port was taken for the other side's")
	}
	if !sendsTo("d8:endpointd7:address7:1.2.3.44:porti40002eee", "40002") {
		t.Error("the other side's port was not found")
	}
}
