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
	u := wantLines(t, "../sbc/osbc-api.service", "SupplementaryGroups=osbc-cdr osbc-trace")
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

// The CDR service holds the signalling service's group for its control socket; the same group reads the private keys under /etc/osbc/tls and the capture secret
// under /etc/kamailio. The places of those, and of the other services' secrets, are not in the service's view of the system. Directories only: systemd's
// inaccessible node cannot be mounted over a file under SELinux (status 226/NAMESPACE, seen on the lab with osbc-files-net).
func TestTheCDRServiceCannotSeeTheSecretsItsGroupCouldRead(t *testing.T) {
	var line string
	for l := range unitLines(readFile(t, "../sbc/osbc-cdr.service")) {
		if strings.HasPrefix(l, "InaccessiblePaths=") {
			line = strings.TrimPrefix(l, "InaccessiblePaths=")
		}
	}
	if line == "" {
		t.Fatal("the unit hides nothing")
	}
	got := map[string]bool{}
	for _, p := range strings.Fields(line) {
		if !strings.HasPrefix(p, "-") {
			t.Errorf("%s: a path that is not there makes the unit fail to start: write it with a leading -", p)
		}
		got[strings.TrimPrefix(p, "-")] = true
	}
	for _, want := range []string{"/etc/osbc", "/etc/kamailio", "/etc/osbc-ha", "/etc/osbc-api", "/etc/osbc-capture", "/var/lib/osbc", "/var/lib/osbc-crl"} {
		if !got[want] {
			t.Errorf("%s is not hidden", want)
		}
	}
	for p := range got {
		// what the service needs: its configuration, its store, and the control socket of the signalling service
		for _, need := range []string{"/etc/osbc-cdr", "/var/lib/osbc-cdr", "/run/kamailio", "/run", "/etc", "/var/lib", "/usr", "/"} {
			if p == need {
				t.Errorf("%s is hidden, and the service needs it", p)
			}
		}
		// a file is not hidden by a path: a directory has no extension
		if strings.Contains(p[strings.LastIndex(p, "/"):], ".") || strings.HasSuffix(p, ".cfg") {
			t.Errorf("%s looks like a file", p)
		}
	}
	if !strings.Contains(readFile(t, "../../internal/render/kamailio.go"), `"unix:/run/kamailio/kamailio_ctl"`) {
		t.Error("the control socket is not where this test says the service needs it")
	}
}
