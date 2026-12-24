// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/support"
)

// The support bundle (cmd/osbc-support, docs/SUPPORT-BUNDLE.md) is made beside calls: it must never take the processor, the disk or the memory they need.
func TestTheSupportBundleIsMadeWithTheLowestPriority(t *testing.T) {
	u := wantLines(t, "../sbc/osbc-support.service", "Type=oneshot", "ExecStart=/usr/sbin/osbc-support run -owner osbc", "ExecStopPost=/usr/sbin/osbc-support clean", "TimeoutStartSec=14min",
		"Nice=19", "CPUSchedulingPolicy=idle", "IOSchedulingClass=idle", "CPUWeight=1", "IOWeight=1", "CPUQuota=50%", "MemoryMax=512M", "MemorySwapMax=0", "OOMScoreAdjust=900", "LimitCORE=0",
		"CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN", "NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/var/spool/osbc-support /var/lib/osbc-support", "SupplementaryGroups=osbc osbc-trace",
		"IPAddressDeny=any", "IPAddressAllow=localhost", "ProtectHome=yes", "PrivateDevices=yes", "SystemCallFilter=@system-service",
		"RuntimeDirectory="+strings.TrimPrefix(support.DefaultRun, "/run/"), "RuntimeDirectoryMode=0755")
	if u["[Install]"] {
		t.Error("the service must not be enabled: a request starts it")
	}
	wantLines(t, "../sbc/osbc-support.path", "PathExists="+support.DefaultSpool+"/"+support.RequestFile, "Unit=osbc-support.service", "WantedBy=multi-user.target")
	wantLines(t, "../sbc/osbc-support-clean.service", "ExecStart=/usr/sbin/osbc-support clean", "CapabilityBoundingSet=", "PrivateNetwork=yes", "ProtectSystem=strict", "SupplementaryGroups=osbc", "ReadWritePaths=/var/spool/osbc-support /var/lib/osbc-support")
	wantLines(t, "../sbc/osbc-support-clean.timer", "OnUnitActiveSec=15min", "OnBootSec=2min", "Unit=osbc-support-clean.service")
}

func TestTheSupportBundleIsInTheImageAndItsOpeningToolIsNot(t *testing.T) {
	c := imageText(t)
	for _, want := range []string{"./cmd/osbc-support", "/out/osbc-support", "/usr/lib/systemd/system/osbc-support.service", "/usr/lib/systemd/system/osbc-support.path", "/usr/lib/systemd/system/osbc-support-clean.timer"} {
		if !strings.Contains(c, want) {
			t.Errorf("the image lacks %q", want)
		}
	}
	if strings.Contains(c, "osbc-support-open") {
		t.Error("the tool that opens bundles is in the image")
	}
	for _, re := range []string{`systemctl enable [^\n]*osbc-support\.path`, `systemctl enable [^\n]*osbc-support-clean\.timer`} {
		if !regexp.MustCompile(re).MatchString(c) {
			t.Errorf("the image does not match %s", re)
		}
	}
	tmp := strings.Split(readFile(t, "../sbc/osbc-tmpfiles.conf"), "\n")
	for _, want := range []string{"d " + support.DefaultSpool + " 2770 osbc osbc -", "d " + support.DefaultState + " 2750 root osbc -"} {
		if !slices.Contains(tmp, want) {
			t.Errorf("osbc-tmpfiles.conf lacks %q", want)
		}
	}
	if !regexp.MustCompile(`ReadWritePaths=[^\n]*-/var/spool/osbc-support `).MatchString(readFile(t, "../sbc/osbc-api.service")) || strings.Contains(readFile(t, "../sbc/osbc-api.service"), support.DefaultState) {
		t.Error("the management service writes the spool, and not the folder of the bundle")
	}
}
