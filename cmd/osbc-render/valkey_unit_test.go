// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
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
	c, err := imagesteps.Text("../..")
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

// The relay's configuration is no longer world readable (it holds the password of the session database): the two helpers that read its ports are of the relay's
// group, and no other unit of the image is given it by accident.
func TestTheHelpersThatReadTheRelaysPortsAreOfTheRelaysGroup(t *testing.T) {
	for _, f := range []string{"osbc-sigstatus.service", "osbc-reaper.service"} {
		b, err := os.ReadFile("../../packaging/sbc/" + f) //nolint:gosec // a fixed list of files of the repository
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), " ngcp-rtpengine\n") && !strings.Contains(string(b), "\nSupplementaryGroups=ngcp-rtpengine\n") {
			t.Errorf("%s cannot read the relay's configuration", f)
		}
	}
}

// The installer has no capability: it cannot become another user, nor give a file to a group it is not in. So the password of the session database is left for it by
// a unit that runs as the key's user, in a file of that user's group, and the installer is a member of that group and of the relay's.
func TestTheInstallerCanGetThePasswordAndGiveTheRelaysFileToItsGroupWithoutAnyCapability(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile("../../packaging/sbc/" + f) //nolint:gosec // a fixed list of files of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	apply := read("osbc-apply.service")
	if !strings.Contains(apply, "\nSupplementaryGroups=osbc osbc-ha ngcp-rtpengine osbc-lost osbc-i3log osbc-msrp osbc-siprec osbc-cdr osbc-snmp kamailio\n") || !strings.Contains(apply, "\nCapabilityBoundingSet=\n") {
		t.Errorf("osbc-apply.service:\n%s", apply)
	}
	u := read("osbc-ha-password.service")
	for _, want := range []string{
		"\nUser=osbc-ha\n", "\nGroup=osbc-ha\n", "\nType=oneshot\n", "\nRuntimeDirectory=osbc-ha-password\n", "\nRuntimeDirectoryMode=0750\n", "\nRuntimeDirectoryPreserve=yes\n", "\nUMask=0027\n",
		"\nExecStart=/usr/sbin/osbc-ha session-password -out /run/osbc-ha-password/password\n", "\nCapabilityBoundingSet=\n", "\nNoNewPrivileges=yes\n", "\nPrivateNetwork=yes\n",
		"\nProtectSystem=strict\n", "\nReadWritePaths=/run/osbc-ha-password\n", "\nRestrictAddressFamilies=AF_UNIX\n", "\nSystemCallFilter=@system-service\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("osbc-ha-password.service lacks %q", strings.TrimSpace(want))
		}
	}
	cf, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cf, "RUN chmod 0644 /usr/lib/systemd/system/osbc-ha-password.service\n") {
		t.Error("the image does not have osbc-ha-password.service")
	}
}
