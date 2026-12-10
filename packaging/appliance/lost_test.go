// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The LoST sidecar (cmd/osbc-lost, docs/LOST.md) is built into the product image and stays inert until a configuration is installed for it.

func TestTheLoSTSidecarUnitIsHardened(t *testing.T) {
	b, err := os.ReadFile("../sbc/osbc-lost.service")
	if err != nil {
		t.Fatal(err)
	}
	u := unitLines(string(b))
	for _, want := range []string{
		"User=osbc-lost", "Group=osbc-lost", "ConditionPathExists=/etc/osbc-lost/osbc.json", "ExecStart=/usr/sbin/osbc-lost run",
		"Restart=on-failure", "RestartPreventExitStatus=2", "UMask=0077", "LimitCORE=0",
		"IPAddressDeny=any", "IPAddressAllow=localhost", "SocketBindAllow=tcp:8095", "SocketBindDeny=any",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
		"ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectHostname=yes", "ProtectClock=yes", "ProtectProc=invisible", "ProcSubset=pid",
		"PrivateIPC=yes", "RemoveIPC=yes", "PrivateUsers=yes", "RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "RestrictRealtime=yes", "LockPersonality=yes",
		"MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM", "SystemCallArchitectures=native",
		// no unix sockets: the signalling service's control socket is one
		"RestrictAddressFamilies=AF_INET AF_INET6",
	} {
		if !u[want] {
			t.Errorf("osbc-lost.service lacks %s", want)
		}
	}
	for line := range u {
		if strings.HasPrefix(line, "SupplementaryGroups=") || strings.HasPrefix(line, "ReadWritePaths=") ||
			(strings.HasPrefix(line, "IPAddressAllow=") && line != "IPAddressAllow=localhost") {
			t.Errorf("more than it needs: %s", line)
		}
	}
}

func TestTheLoSTSidecarIsInstalledInTheImage(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	c := read("../sbc/Containerfile")
	for _, want := range []string{
		"./cmd/osbc-lost", "/out/osbc-lost", "packaging/sbc/osbc-lost.service", "/usr/sbin/osbc-lost", "/usr/lib/systemd/system/osbc-lost.service",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
	if !regexp.MustCompile(`useradd --system --uid 256 --gid 256 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-lost`).MatchString(c) {
		t.Error("the user osbc-lost is not made, or has a group, a home or a shell")
	}
	if !regexp.MustCompile(`systemctl enable [^\n]*osbc-lost\.service`).MatchString(c) {
		t.Error("the unit is not enabled (its condition keeps it from starting)")
	}
	if !regexp.MustCompile(`(?m)^d /etc/osbc-lost 0750 root osbc-lost -$`).MatchString(read("../sbc/osbc-tmpfiles.conf")) {
		t.Error("osbc-tmpfiles.conf does not make /etc/osbc-lost (root's, read by the service's group)")
	}
	s := read("check-appliance.sh")
	if !regexp.MustCompile(`for b in [^\n]*osbc-lost[^\n]*; do`).MatchString(s) || !regexp.MustCompile(`osbc-lost\.service [^\n]*chronyd\.service`).MatchString(s) {
		t.Error("check-appliance.sh does not check the binary and the unit")
	}
}
