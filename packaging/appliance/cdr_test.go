// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"regexp"
	"strings"
	"testing"
)

// The call detail record service (cmd/osbc-cdr, docs/CDR.md) runs always (records are made unless the section switches them off), with no network, and
// writes one directory that only its group reads.
func TestTheCDRServiceUnitIsHardenedAndHasNoNetwork(t *testing.T) {
	u := wantLines(t, "../sbc/osbc-cdr.service",
		"User=osbc-cdr", "Group=osbc-cdr", "SupplementaryGroups=kamailio", "ExecStart=/usr/sbin/osbc-cdr run -state /var/lib/osbc-cdr -config /etc/osbc-cdr/osbc.json",
		"StateDirectory=osbc-cdr", "StateDirectoryMode=0750", "UMask=0027", "Restart=on-failure", "RestartPreventExitStatus=2", "StartLimitIntervalSec=0", "LimitCORE=0",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectHostname=yes", "ProtectClock=yes",
		"ProtectProc=invisible", "ProcSubset=pid", "PrivateIPC=yes", "RemoveIPC=yes", "RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "RestrictRealtime=yes",
		"LockPersonality=yes", "MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM", "SystemCallArchitectures=native",
		"PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX")
	for line := range u {
		if strings.HasPrefix(line, "ConditionPathExists=") || strings.HasPrefix(line, "ReadWritePaths=") {
			t.Errorf("more or less than it should: %s", line)
		}
	}
}

func TestTheManagementServiceReadsTheRecordsThroughTheServicesGroup(t *testing.T) {
	u := wantLines(t, "../sbc/osbc-api.service", "SupplementaryGroups=osbc-cdr")
	for line := range u {
		if strings.HasPrefix(line, "ReadWritePaths=") && strings.Contains(line, "osbc-cdr") {
			t.Errorf("the management service writes the CDR service's store: %s", line)
		}
	}
}

func TestTheCDRServiceIsInstalledInTheImage(t *testing.T) {
	c := readFile(t, "../sbc/Containerfile")
	for _, want := range []string{"./cmd/osbc-cdr", "/out/osbc-cdr", "packaging/sbc/osbc-cdr.service", "/usr/sbin/osbc-cdr", "/usr/lib/systemd/system/osbc-cdr.service"} {
		if !strings.Contains(c, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
	for _, re := range []string{
		`groupadd --system --gid 261 osbc-cdr`,
		`useradd --system --uid 261 --gid 261 --groups kamailio --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-cdr`,
		`systemctl enable [^\n]*osbc-cdr\.service`,
	} {
		if !regexp.MustCompile(re).MatchString(c) {
			t.Errorf("the image does not match %s", re)
		}
	}
	if !regexp.MustCompile(`(?m)^d /etc/osbc-cdr 0750 root osbc-cdr -$`).MatchString(readFile(t, "../sbc/osbc-tmpfiles.conf")) {
		t.Error("osbc-tmpfiles.conf does not make /etc/osbc-cdr (root's, read by the service's group)")
	}
	s := readFile(t, "check-appliance.sh")
	if !regexp.MustCompile(`for b in [^\n]*osbc-cdr[^\n]*; do`).MatchString(s) || !regexp.MustCompile(`osbc-cdr\.service`).MatchString(s) {
		t.Error("check-appliance.sh does not check the binary and the unit")
	}
}

func TestTheHelperCanGiveTheCDRServiceItsConfiguration(t *testing.T) {
	apply := unitLines(readFile(t, "../sbc/osbc-apply.service"))
	if !apply["SupplementaryGroups=osbc osbc-ha ngcp-rtpengine osbc-lost osbc-i3log osbc-msrp osbc-siprec osbc-cdr"] {
		t.Error("the helper cannot give a file to the CDR service's group")
	}
	for line := range apply {
		if strings.HasPrefix(line, "ReadWritePaths=") && !strings.Contains(line, " -/etc/osbc-cdr") {
			t.Errorf("the helper cannot write the CDR service's folder: %s", line)
		}
	}
}
