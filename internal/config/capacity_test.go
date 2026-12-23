// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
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
	lo, hi := ephemeralRange(t)
	if lo != EphemeralPortMin || hi != EphemeralPortMax {
		t.Errorf("the sysctl file sets %d to %d: the constants EphemeralPortMin and EphemeralPortMax say %d to %d", lo, hi, EphemeralPortMin, EphemeralPortMax)
	}
	if hi >= MediaPortMin || lo < 1024 || hi-lo < 4000 {
		t.Errorf("ephemeral ports %d to %d: they must be below the relay's %d, above the well-known ports, and at least 4000 wide", lo, hi, MediaPortMin)
	}
}

// The relay's range runs to the last port: the kernel's ephemeral ports are below it.
func TestTheMediaRangeEndsAtTheLastPort(t *testing.T) {
	if MediaPortMax != 65535 {
		t.Errorf("the media range ends at %d, not at 65535", MediaPortMax)
	}
}

// The ephemeral range holds none of the appliance's fixed listeners: SIP (5060, 5061), the HA sync (7912), the API (8443) and valkey (6379).
// A socket an outgoing connection takes first would otherwise keep a service from binding its port at start.
func TestTheEphemeralRangeHoldsNoFixedListener(t *testing.T) {
	lo, hi := ephemeralRange(t)
	for _, p := range []int{5060, 5061, 6379, HAHeartbeatPort, HASyncPort, HADMQPort, DefaultHTTPSPort} {
		if p >= lo && p <= hi {
			t.Errorf("port %d is a fixed listener inside the ephemeral range %d to %d", p, lo, hi)
		}
	}
}

// ephemeralRange reads the kernel's ephemeral range from the packaged sysctl file.
func ephemeralRange(t *testing.T) (int, int) {
	t.Helper()
	b, err := os.ReadFile("../../packaging/sbc/sysctl-osbc.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") && strings.TrimSpace(k) == "net.ipv4.ip_local_port_range" {
			f := strings.Fields(v)
			if len(f) != 2 {
				t.Fatalf("no ephemeral range: %q", v)
			}
			lo, _ := strconv.Atoi(f[0])
			hi, _ := strconv.Atoi(f[1])
			return lo, hi
		}
	}
	t.Fatal("the sysctl file sets no ephemeral range")
	return 0, 0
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
	if !strings.Contains(imageText(t), "COPY packaging/sbc/modules-osbc.conf /usr/lib/modules-load.d/50-osbc.conf") {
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

func imageText(t *testing.T) string {
	t.Helper()
	s, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	return s
}
