// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
)

// The journal shipper (cmd/osbc-logfwd, docs/MONITORING.md) is part of the product image (packaging/sbc, where every Go program of the product is built and
// its unit installed); the appliance disk is made from that image. It stays inert until the operator writes /etc/osbc-logfwd/logship.json.

func logfwdUnit(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../sbc/osbc-logfwd.service")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func unitLines(s string) map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			m[l] = true
		}
	}
	return m
}

func TestTheJournalShipperUnitIsHardened(t *testing.T) {
	u := unitLines(logfwdUnit(t))
	for _, want := range []string{
		"User=osbc-logfwd", "Group=osbc-logfwd",
		// the journal is readable by root and the group systemd-journal only (nobody who logs in is in it): the service user is a member
		"SupplementaryGroups=systemd-journal",
		"StateDirectory=osbc-logfwd",
		"ConditionPathExists=/etc/osbc-logfwd/logship.json",
		"Wants=network-online.target",
		"ExecStart=/usr/sbin/osbc-logfwd run",
		"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"CapabilityBoundingSet=", "AmbientCapabilities=",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
		"MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "SystemCallArchitectures=native",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectHostname=yes", "ProtectClock=yes",
		"RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "RestrictRealtime=yes", "LockPersonality=yes", "UMask=0077",
		"SocketBindDeny=any",
		"Restart=on-failure",
	} {
		if !u[want] {
			t.Errorf("osbc-logfwd.service lacks %s", want)
		}
	}
	for line := range u {
		switch {
		case strings.HasPrefix(line, "User=") && line != "User=osbc-logfwd", strings.HasPrefix(line, "DynamicUser=") && line != "DynamicUser=no":
			t.Errorf("the service runs as another user: %s", line)
		case strings.HasPrefix(line, "ReadWritePaths=") && strings.Contains(line, "/var/log"):
			t.Errorf("the shipper must not write to the logs it ships: %s", line)
		case strings.HasPrefix(line, "AmbientCapabilities=") && line != "AmbientCapabilities=":
			t.Errorf("a capability is given: %s", line)
		case strings.HasPrefix(line, "RestrictAddressFamilies=") && strings.Contains(line, "AF_PACKET"), strings.HasPrefix(line, "RestrictAddressFamilies=") && strings.Contains(line, "AF_NETLINK"):
			t.Errorf("an address family it does not need: %s", line)
		case strings.HasPrefix(line, "SupplementaryGroups=") && line != "SupplementaryGroups=systemd-journal":
			t.Errorf("a group beyond the journal's: %s (kamailio would give it the signalling service's control socket)", line)
		case strings.HasPrefix(line, "PermissionsStartOnly=") || strings.HasPrefix(line, "ExecStartPre=+") || strings.HasPrefix(line, "ExecStart=+") || strings.HasPrefix(line, "ExecStart=!"):
			t.Errorf("a step that runs with more privilege: %s", line)
		}
	}
}

func TestTheJournalShipperIsInstalledAndEnabledInTheImage(t *testing.T) {
	c, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"./cmd/osbc-logfwd",                           // built with the other programs
		"/out/osbc-logfwd",                            // copied from the build stage
		"packaging/sbc/osbc-logfwd.service",           // the unit
		"useradd --system --uid 255 --gid 255",        // the user, with the group of the journal
		"--groups systemd-journal",                    // read access to the journal
		"/usr/sbin/osbc-logfwd",                       // installed where the unit starts it
		"/usr/lib/systemd/system/osbc-logfwd.service", // and owned by root
	} {
		if !strings.Contains(c, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
	if !regexp.MustCompile(`systemctl enable [^\n]*osbc-logfwd\.service`).MatchString(c) {
		t.Error("the unit is not enabled in the image")
	}
	if !regexp.MustCompile(`(?m)^After=[^\n]*network-online\.target`).MatchString(logfwdUnit(t)) {
		t.Error("the unit does not wait for the network")
	}
	// the unit's own user: not a login, no home
	if !regexp.MustCompile(`useradd --system --uid 255 --gid 255 [^;]*--shell /usr/sbin/nologin osbc-logfwd`).MatchString(c) {
		t.Error("the user osbc-logfwd has a shell")
	}
	tm, err := os.ReadFile("../sbc/osbc-tmpfiles.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^d /etc/osbc-logfwd 0750 root osbc-logfwd -$`).Match(tm) {
		t.Error("osbc-tmpfiles.conf does not make /etc/osbc-logfwd (root's, read by the service's group)")
	}
}

func TestTheApplianceCheckKnowsTheJournalShipper(t *testing.T) {
	b, err := os.ReadFile("check-appliance.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !regexp.MustCompile(`for b in [^\n]*osbc-logfwd[^\n]*; do`).MatchString(s) {
		t.Error("check-appliance.sh does not look for the binary")
	}
	if !regexp.MustCompile(`osbc-maint\.path osbc-logfwd\.service chronyd\.service`).MatchString(s) {
		t.Error("check-appliance.sh does not check that the unit is enabled")
	}
}
