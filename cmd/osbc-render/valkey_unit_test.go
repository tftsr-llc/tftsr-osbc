// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"strings"
	"testing"
)

// The session database of the media relay (docs/HA-REPLICATION.md) belongs to a pair only and holds sessions of emergency calls: its unit starts only when the HA
// runtime file is there, after the addresses are up, tries again when the address of the link is not yet there, and has what a service that takes connections needs.
func TestTheSessionDatabaseUnitIsAPairsAndIsHardened(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/valkey-osbc.conf")
	if err != nil {
		t.Fatal(err)
	}
	u := string(b)
	for _, want := range []string{
		"\n[Unit]\n",
		"\nConditionPathExists=/etc/osbc-ha-runtime/runtime.json\n",
		"\nAfter=osbc-hostnet-boot.service osbc-firewall.service\n",
		"\n[Service]\n",
		"\nRestart=on-failure\n",
		"\nRestartSec=2s\n",
		"\nCapabilityBoundingSet=\n",
		"\nAmbientCapabilities=\n",
		"\nNoNewPrivileges=yes\n",
		"\nProtectSystem=strict\n",
		"\nProtectHome=yes\n",
		"\nPrivateTmp=yes\n",
		"\nPrivateDevices=yes\n",
		"\nProtectKernelTunables=yes\n",
		"\nProtectKernelModules=yes\n",
		"\nProtectKernelLogs=yes\n",
		"\nProtectControlGroups=yes\n",
		"\nRestrictNamespaces=yes\n",
		"\nRestrictSUIDSGID=yes\n",
		"\nRestrictRealtime=yes\n",
		"\nLockPersonality=yes\n",
		"\nMemoryDenyWriteExecute=yes\n",
		"\nSystemCallArchitectures=native\n",
		"\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n",
		"\nSystemCallFilter=@system-service\n",
		"\nStartLimitIntervalSec=0\n",
		"\nEnvironmentFile=\n",
		"\nProtectProc=invisible\n",
		"\nProcSubset=pid\n",
		"\nRemoveIPC=yes\n",
		"\nMemoryMax=",
		"\nTasksMax=",
		"\nUMask=0077\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("the drop-in lacks %q", strings.TrimSpace(want))
		}
	}
	// a service with the packaged settings of its own file system must not be given more
	for _, bad := range []string{"ReadWritePaths=/etc", "Capability=CAP_", "AmbientCapabilities=CAP", "RestrictAddressFamilies=AF_PACKET", "AF_NETLINK", "User=root", "WantedBy="} {
		if strings.Contains(u, bad) {
			t.Errorf("the drop-in has %q", bad)
		}
	}
	c, err := os.ReadFile("../../packaging/sbc/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(c), "valkey-osbc.conf /usr/lib/systemd/system/valkey.service.d/10-osbc.conf") {
		t.Error("the Containerfile does not install the drop-in")
	}
	if strings.Contains(string(c), "enable valkey") || strings.Contains(string(c), "valkey.service osbc") {
		t.Error("the database must not be enabled in the image: only a pair has one")
	}
}
