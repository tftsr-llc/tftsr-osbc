// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"errors"
	"maps"
	"slices"
	"testing"
)

func TestTheAddressesOfTheTrunksAreRead(t *testing.T) {
	const listing = "{\n\tNRSETS: 1\n\tRECORDS: {\n\t\tSET: {\n\t\t\tID: 1\n\t\t\tTARGETS: {\n\t\t\t\tDEST: {\n\t\t\t\t\tURI: sip:192.0.2.1:5060;transport=udp\n\t\t\t\t\tFLAGS: AP\n\t\t\t\t\tPRIORITY: 100\n\t\t\t\t}\n" +
		"\t\t\t\tDEST: {\n\t\t\t\t\tURI: sip:192.0.2.2:5060;transport=udp\n\t\t\t\t\tFLAGS: IP\n\t\t\t\t}\n\t\t\t\tDEST: {\n\t\t\t\t\tURI: sip:192.0.2.3:5061;transport=tls\n\t\t\t\t\tFLAGS: DX\n\t\t\t\t}\n\t\t\t\tDEST: {\n\t\t\t\t\tURI: sip:192.0.2.4:5060;transport=udp\n\t\t\t\t\tFLAGS: TP\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\n"
	want := map[string]bool{"sip:192.0.2.1:5060;transport=udp": true, "sip:192.0.2.2:5060;transport=udp": false, "sip:192.0.2.3:5061;transport=tls": false, "sip:192.0.2.4:5060;transport=udp": true}
	if got := ParseDispatcher([]byte(listing)); !maps.Equal(got, want) {
		t.Errorf("%v", got)
	}
	for _, bad := range []string{"", "error: 500 - command dispatcher.list not found\n", "URI: a\nFLAGS: ?\n", "FLAGS: AP\n", "URI: a b\nFLAGS: AP\n"} {
		if got := ParseDispatcher([]byte(bad)); got != nil {
			t.Errorf("%q: %v", bad, got)
		}
	}
}

func TestTheCallsOfTheCappedTrunksAreCounted(t *testing.T) {
	sizes := map[string]any{"cap_1": int64(3), "cap_2": int64(0)}
	rpc := func(_ string, args ...any) ([]any, error) {
		if v, ok := sizes[args[0].(string)]; ok { //nolint:forcetypeassert // the test's own
			return []any{v}, nil
		}
		return nil, errors.New("404 Profile not found")
	}
	if got := CappedCalls(rpc); !slices.Equal(got, []int{3, 0}) {
		t.Errorf("%v", got)
	}
	sizes["cap_1"] = "many"
	if got := CappedCalls(rpc); got != nil {
		t.Errorf("%v", got)
	}
}
