// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// maxAddresses bounds the addresses read: 1000 trunks of 9 (8 addresses, and one of them a second time).
const maxAddresses = 9000

// How often the calls of the trunks with a limit are counted: every second time the status is published. One count is one command to the signalling service for each of
// those trunks. For 1000 of them the helper and the socket take some 10 ms (BenchmarkTheCallsOf1000Trunks) and the service counts in the process of its control
// socket, which handles no call. cappedTime ends an attempt that takes too long, well within the time the unit has.
const (
	cappedEvery = 55 * time.Second
	cappedTime  = 10 * time.Second
)

// AddressKey names an address of a trunk in Status.Addresses: two trunks can have the same address, and each is checked for itself.
func AddressKey(set int, uri string) string { return strconv.Itoa(set) + " " + uri }

// CollectTrunks asks a service that runs what only the SNMPv3 agent shows of the trunks, and when the service was started. prev is the status before.
func CollectTrunks(run Run, rpc binrpc.RPC, st *Status, prev Status) {
	if !st.Kamailio.Serves() {
		return
	}
	st.KamailioSince = since(run, "kamailio")
	if b, err := run("kamcmd", "-s", kamailioCtl, "dispatcher.list"); err == nil { // refused when no trunk has a second address
		st.Addresses = ParseDispatcher(b)
	}
	// the counts are in the order of the trunks: those of a service that was started again since can be of other trunks
	if age := st.Time.Sub(prev.CappedTime); age >= 0 && age < cappedEvery && !st.KamailioSince.IsZero() && st.KamailioSince.Equal(prev.KamailioSince) {
		st.CappedCalls, st.CappedTime = prev.CappedCalls, prev.CappedTime
		return
	}
	st.CappedCalls, st.CappedTime = cappedCalls(rpc, cappedTime), st.Time
}

// since is when a unit was started, zero when that is not known.
func since(run Run, name string) time.Time {
	b, err := run("systemctl", "show", name, "--timestamp=unix", "-p", "ActiveEnterTimestamp")
	if err != nil {
		return time.Time{}
	}
	v, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "ActiveEnterTimestamp=@")
	n, err := strconv.ParseInt(v, 10, 64)
	if !ok || err != nil || n <= 0 || n > 1<<33 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}

// ParseDispatcher reads the output of `kamcmd dispatcher.list`: each address (the number of its set, and the URI: AddressKey) and, from the first letter of its flags, whether calls are sent to it (A active, T
// one check missed; I inactive and D disabled are down). Nil when the output is not that listing.
func ParseDispatcher(b []byte) map[string]bool {
	out := map[string]bool{}
	uri, set := "", 0
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		switch k {
		case "ID":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return nil
			}
			set = n
		case "URI":
			uri = v
			if len(uri) > 300 || !safeCallID(uri) {
				return nil
			}
		case "FLAGS":
			if set == 0 || uri == "" || v == "" || !strings.ContainsRune("ATID", rune(v[0])) || len(out) == maxAddresses {
				return nil
			}
			out[AddressKey(set, uri)] = v[0] == 'A' || v[0] == 'T'
			uri = ""
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// cappedCalls asks for the calls held at each trunk with a limit of calls: the signalling service numbers them from 1, and refuses the number after the last. There is
// no count when it takes longer than limit.
func cappedCalls(rpc binrpc.RPC, limit time.Duration) []int {
	var out []int
	start := time.Now()
	for i := 1; i <= 1000; i++ {
		if time.Since(start) >= limit {
			return nil
		}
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
