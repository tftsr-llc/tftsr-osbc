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

func packaged(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../packaging/sbc/" + name) //nolint:gosec // a file of this repository
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func setting(text, key string) int {
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}

// What the kernel gives by default is made for far less than thousands of calls: a burst of packets is dropped, and a full table of
// tracked connections drops new calls.
func TestTheKernelIsSizedForThousandsOfCalls(t *testing.T) {
	sysctl := packaged(t, "sysctl-osbc.conf")
	for key, least := range map[string]int{
		"net.core.rmem_max":              16 << 20,
		"net.core.wmem_max":              16 << 20,
		"net.core.netdev_max_backlog":    10000,
		"net.netfilter.nf_conntrack_max": 524288, // 6000 calls are 24000 media flows, and signalling beside them
	} {
		if got := setting(sysctl, key); got < least {
			t.Errorf("%s = %d, want at least %d", key, got, least)
		}
	}
	// the key of the connection table exists only with its module loaded, which comes before the settings are applied
	if !strings.Contains(packaged(t, "modules-osbc.conf"), "\nnf_conntrack\n") {
		t.Error("the connection tracking module is not loaded at boot")
	}
	if !strings.Contains(packaged(t, "Containerfile"), "COPY packaging/sbc/modules-osbc.conf /usr/lib/modules-load.d/50-osbc.conf") {
		t.Error("the image does not install the module list")
	}
}

// Every TCP and TLS connection is an open file: the default of 1024 is below the connections the signalling service is set up to take.
func TestTheSignallingServiceMayOpenEnoughFiles(t *testing.T) {
	for _, name := range []string{"osbc-hardening.conf", "osbc-hardening-instance.conf"} {
		if got := setting(packaged(t, name), "LimitNOFILE"); got < 16384 {
			t.Errorf("%s: LimitNOFILE %d", name, got)
		}
	}
}
