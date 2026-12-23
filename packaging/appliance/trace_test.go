// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"regexp"
	"strings"
	"testing"
)

// The SIP trace service (cmd/osbc-trace, docs/TRACE.md) runs always, with no network, and writes no file: its memory is all there is of a trace.
func TestTheTraceServiceUnitIsHardenedAndHasNoNetwork(t *testing.T) {
	u := wantLines(t, "../sbc/osbc-trace.service",
		"User=osbc-trace", "Group=osbc-trace", "SupplementaryGroups=kamailio", "ExecStart=/usr/sbin/osbc-trace run",
		"RuntimeDirectory=osbc-trace", "RuntimeDirectoryMode=0750", "MemorySwapMax=0", "UMask=0027", "Restart=on-failure", "RestartPreventExitStatus=2", "StartLimitIntervalSec=0", "LimitCORE=0",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectHostname=yes", "ProtectClock=yes",
		"ProtectProc=invisible", "ProcSubset=pid", "PrivateIPC=yes", "RemoveIPC=yes", "RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "RestrictRealtime=yes",
		"LockPersonality=yes", "MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM", "SystemCallArchitectures=native",
		"PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX")
	for line := range u {
		if strings.HasPrefix(line, "ConditionPathExists=") || strings.HasPrefix(line, "ReadWritePaths=") || strings.HasPrefix(line, "StateDirectory=") {
			t.Errorf("more or less than it should: %s", line)
		}
	}
}

func TestTheTraceServiceIsInstalledInTheImage(t *testing.T) {
	c := readFile(t, "../sbc/Containerfile")
	for _, want := range []string{"./cmd/osbc-trace", "/out/osbc-trace", "packaging/sbc/osbc-trace.service", "/usr/sbin/osbc-trace", "/usr/lib/systemd/system/osbc-trace.service"} {
		if !strings.Contains(c, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
	for _, re := range []string{
		`groupadd --system --gid 262 osbc-trace`,
		`useradd --system --uid 262 --gid 262 --groups kamailio --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-trace`,
		`systemctl enable [^\n]*osbc-trace\.service`,
	} {
		if !regexp.MustCompile(re).MatchString(c) {
			t.Errorf("the image does not match %s", re)
		}
	}
	s := readFile(t, "check-appliance.sh")
	if !regexp.MustCompile(`for b in [^\n]*osbc-trace[^\n]*; do`).MatchString(s) || !regexp.MustCompile(`osbc-trace\.service`).MatchString(s) {
		t.Error("check-appliance.sh does not check the binary and the unit")
	}
}

func TestTheTraceServiceCannotSeeTheSecretsItsGroupCouldRead(t *testing.T) {
	var line string
	for l := range unitLines(readFile(t, "../sbc/osbc-trace.service")) {
		if strings.HasPrefix(l, "InaccessiblePaths=") {
			line = strings.TrimPrefix(l, "InaccessiblePaths=") + " "
		}
	}
	for _, want := range []string{"/etc/osbc", "/etc/kamailio", "/etc/osbc-ha", "/etc/osbc-api", "/etc/osbc-capture", "/etc/osbc-cdr", "/var/lib/osbc", "/var/lib/osbc-crl", "/var/lib/osbc-cdr"} {
		if !strings.Contains(line, "-"+want+" ") {
			t.Errorf("%s is not hidden", want)
		}
	}
}
