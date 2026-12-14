// SPDX-License-Identifier: AGPL-3.0-only

package capture

import (
	"encoding/json"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

// The signalling service marks the start of its handling of a call and the end of it: those are CallStart and CallEnd events (NENA-STA-010, 4.12.3), of the
// incoming call, naming the caller's side.
func TestDecodeTheStartAndTheEndOfACall(t *testing.T) {
	for kind, want := range map[string]i3log.Type{"start": i3log.CallStart, "end": i3log.CallEnd, "in": i3log.CallSignalingMessage} {
		m, err := Decode(good(chunk{17, []byte(mark(kind, callURN, incURN, "AbC@192.0.2.1"))}))
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if m.Direction != i3log.Incoming || m.Peer != "192.0.2.1:5060" {
			t.Errorf("%s: direction %q peer %q", kind, m.Direction, m.Peer)
		}
		e, err := m.Event("sbc1.example.com", "county.example.org")
		if err != nil || e.Type() != want {
			t.Fatalf("%s: event %v, err %v, want %s", kind, e, err, want)
		}
		b, err := e.Payload()
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		for member, value := range map[string]string{"callId": callURN, "incidentId": incURN, "callIdSIP": "AbC@192.0.2.1", "direction": "incoming"} {
			if got[member] != value {
				t.Errorf("%s: %s is %v, want %q", kind, member, got[member], value)
			}
		}
		if _, text := got["text"]; text != (kind == "in") {
			t.Errorf("%s: carries the message: %v", kind, text)
		}
	}
}
