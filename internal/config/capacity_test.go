// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// A call takes four ports on a media address (RTP and RTCP towards each side): the range carries far more than the 6000 calls asked for.
func TestTheMediaPortsCarryTheTargetOfConcurrentCalls(t *testing.T) {
	if calls := (MediaPortMax - MediaPortMin + 1) / 4; calls < 10000 {
		t.Errorf("the range carries %d calls", calls)
	}
}

// The kernel gives none of the relay's ports to anything else, and still has ports of its own to give.
func TestTheKernelKeepsOffTheRelaysPorts(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/sysctl-osbc.conf")
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			set[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if got, want := set["net.ipv4.ip_local_reserved_ports"], fmt.Sprintf("%d-%d", MediaPortMin, MediaPortMax); got != want {
		t.Errorf("reserved %q, the relay uses %s", got, want)
	}
	f := strings.Fields(set["net.ipv4.ip_local_port_range"])
	if len(f) != 2 {
		t.Fatalf("no ephemeral range: %q", set["net.ipv4.ip_local_port_range"])
	}
	lo, _ := strconv.Atoi(f[0])
	hi, _ := strconv.Atoi(f[1])
	if lo <= MediaPortMax || hi > 65535 || hi-lo < 8000 {
		t.Errorf("ephemeral ports %d to %d", lo, hi)
	}
}
