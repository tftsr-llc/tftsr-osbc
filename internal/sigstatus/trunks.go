// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"fmt"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// maxAddresses bounds the addresses read: 1000 trunks of 8.
const maxAddresses = 8000

// ParseDispatcher reads the output of `kamcmd dispatcher.list`: each address (URI) and, from the first letter of its flags, whether calls are sent to it (A active, T
// one check missed; I inactive and D disabled are down). Nil when the output is not that listing.
func ParseDispatcher(b []byte) map[string]bool {
	out := map[string]bool{}
	uri := ""
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		switch k {
		case "URI":
			uri = v
			if len(uri) > 300 || !safeCallID(uri) {
				return nil
			}
		case "FLAGS":
			if uri == "" || v == "" || !strings.ContainsRune("ATID", rune(v[0])) || len(out) == maxAddresses {
				return nil
			}
			out[uri] = v[0] == 'A' || v[0] == 'T'
			uri = ""
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// CappedCalls asks for the calls held at each trunk with a limit of calls: the signalling service numbers them from 1, and refuses the number after the last.
func CappedCalls(rpc binrpc.RPC) []int {
	var out []int
	for i := 1; i <= 1000; i++ {
		v, err := rpc("dlg.profile_get_size", fmt.Sprintf("cap_%d", i))
		if err != nil || len(v) != 1 {
			break
		}
		n, ok := v[0].(int64)
		if !ok || n < 0 || n > maxDialogs {
			break
		}
		out = append(out, int(n))
	}
	return out
}
