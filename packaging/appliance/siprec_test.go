// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The recording client (cmd/osbc-siprec, docs/SIPREC.md) and its lookup helper (cmd/osbc-dialog) are built into the image and stay inert until a configuration
// with the siprec section is installed.

func TestTheRecordingServiceUnitIsHardened(t *testing.T) {
	u := unitLines(readFile(t, "../sbc/osbc-siprec.service"))
	for _, want := range []string{
		"User=osbc-siprec", "Group=osbc-siprec", "ConditionPathExists=/etc/osbc-siprec/osbc.json",
		"ExecStart=/usr/sbin/osbc-siprec run -config /etc/osbc-siprec/osbc.json", "RuntimeDirectory=osbc-siprec", "RuntimeDirectoryMode=0755",
		"Restart=on-failure", "RestartPreventExitStatus=2", "UMask=0077", "LimitCORE=0",
		"ExecStartPre=+/usr/sbin/nft -f /usr/share/osbc/osbc-siprec-guard.nft", "ExecReload=+/usr/sbin/nft -f /usr/share/osbc/osbc-siprec-guard.nft",
		"PartOf=nftables.service", "ReloadPropagatedFrom=nftables.service", "After=osbc-dialog.service",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
		"ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectHostname=yes", "ProtectClock=yes", "ProtectProc=invisible", "ProcSubset=pid",
		"PrivateIPC=yes", "RemoveIPC=yes", "RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "RestrictRealtime=yes", "LockPersonality=yes",
		"MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM", "SystemCallArchitectures=native",
		// the lookup helper's socket is a unix socket, and the recording servers are inet
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
	} {
		if !u[want] {
			t.Errorf("osbc-siprec.service lacks %s", want)
		}
	}
	for line := range u {
		// no group of the signalling service: its control socket could end calls
		if strings.HasPrefix(line, "SupplementaryGroups=") || strings.HasPrefix(line, "ReadWritePaths=") {
			t.Errorf("more than it needs: %s", line)
		}
	}
}

func TestTheLookupHelperIsReadOnlyAndAnswersTheRecordingServiceAlone(t *testing.T) {
	u := unitLines(readFile(t, "../sbc/osbc-dialog.service"))
	for _, want := range []string{
		"User=osbc-dialog", "Group=osbc-siprec", "SupplementaryGroups=kamailio", "ConditionPathExists=/etc/osbc-siprec/osbc.json",
		"ExecStart=/usr/sbin/osbc-dialog run -socket /run/osbc-dialog/lookup.sock", "RuntimeDirectory=osbc-dialog", "RuntimeDirectoryMode=0750", "UMask=0007",
		"Restart=on-failure", "RestartPreventExitStatus=2",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
	} {
		if !u[want] {
			t.Errorf("osbc-dialog.service lacks %s", want)
		}
	}
}

func TestOnlyTheManagementServiceMayConnectToTheRecordingControlPort(t *testing.T) {
	u := unitLines(readFile(t, "../sbc/osbc-siprec-guard.nft"))
	for _, want := range []string{
		"table inet osbc_siprec", "delete table inet osbc_siprec", "table inet osbc_siprec {", "chain output {",
		"type filter hook output priority filter; policy accept;",
		`oifname "lo" tcp dport 8098 meta skuid != "osbc" reject with tcp reset`,
	} {
		if !u[want] {
			t.Errorf("osbc-siprec-guard.nft lacks %s", want)
		}
	}
}

func TestTheRecordingServiceIsInstalledInTheImage(t *testing.T) {
	c := readFile(t, "../sbc/Containerfile")
	for _, want := range []string{
		"./cmd/osbc-siprec", "./cmd/osbc-dialog", "/out/osbc-siprec", "/out/osbc-dialog",
		"packaging/sbc/osbc-siprec.service", "packaging/sbc/osbc-dialog.service", "packaging/sbc/osbc-siprec-setup.service",
		"/usr/sbin/osbc-siprec", "/usr/lib/systemd/system/osbc-siprec.service", "/usr/lib/systemd/system/osbc-dialog.service", "/usr/lib/systemd/system/osbc-siprec-setup.service",
		"COPY packaging/sbc/osbc-siprec-guard.nft /usr/share/osbc/osbc-siprec-guard.nft", "COPY packaging/sbc/osbc-siprec-setup /usr/sbin/osbc-siprec-setup",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
	for _, re := range []string{
		`useradd --system --uid 259 --gid 259 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-siprec`,
		`useradd --system --uid 260 --gid 259 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-dialog`,
		`systemctl enable [^\n]*osbc-siprec\.service`, `systemctl enable [^\n]*osbc-dialog\.service`,
	} {
		if !regexp.MustCompile(re).MatchString(c) {
			t.Errorf("the image does not match %s", re)
		}
	}
	if !regexp.MustCompile(`(?m)^d /etc/osbc-siprec 0750 root osbc-siprec -$`).MatchString(readFile(t, "../sbc/osbc-tmpfiles.conf")) {
		t.Error("osbc-tmpfiles.conf does not make /etc/osbc-siprec (root's, read by the service's group)")
	}
	s := readFile(t, "check-appliance.sh")
	if !regexp.MustCompile(`for b in [^\n]*osbc-siprec[^\n]*osbc-siprec-setup[^\n]*osbc-dialog[^\n]*; do`).MatchString(s) || !regexp.MustCompile(`osbc-siprec\.service osbc-dialog\.service`).MatchString(s) {
		t.Error("check-appliance.sh does not check the binaries and the units")
	}
}

func TestTheRecordingServiceIsSetUpByAUnitOfItsOwn(t *testing.T) {
	apply := unitLines(readFile(t, "../sbc/osbc-apply.service"))
	if !apply["SupplementaryGroups=osbc osbc-ha ngcp-rtpengine osbc-lost osbc-i3log osbc-msrp osbc-siprec osbc-cdr"] {
		t.Error("the helper cannot give a file to the recording service's group")
	}
	for line := range apply {
		if strings.HasPrefix(line, "ReadWritePaths=") && !strings.Contains(line, " -/etc/osbc-siprec") {
			t.Errorf("the helper cannot write the recording service's folder: %s", line)
		}
	}
	u := unitLines(readFile(t, "../sbc/osbc-siprec-setup.service"))
	for _, want := range []string{"Type=oneshot", "ExecStart=/usr/sbin/osbc-siprec-setup", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "RestrictAddressFamilies=AF_UNIX"} {
		if !u[want] {
			t.Errorf("osbc-siprec-setup.service lacks %s", want)
		}
	}
}

// The script, with a systemctl and an osbc-siprec that record what they were asked.
func TestTheRecordingSetupScript(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho "+name+" \"$@\" >>"+calls+"\n"+body), 0o755); err != nil { //nolint:gosec // a test stub
			t.Fatal(err)
		}
	}
	stub("systemctl", `[ "$1" = is-active ] && [ -n "$DOWN" ] && exit 3`+"\nexit 0\n")
	stub("osbc-siprec", `[ -z "$FAIL" ]`+"\n")
	conf := filepath.Join(dir, "osbc.json")
	run := func(env ...string) (string, error) {
		_ = os.Remove(calls)
		cmd := exec.Command("sh", "../sbc/osbc-siprec-setup") //nolint:noctx // a test
		cmd.Env = append([]string{"PATH=" + dir + ":/usr/bin:/bin", "OSBC_SIPREC_BIN=" + filepath.Join(dir, "osbc-siprec"), "OSBC_SIPREC_CONFIG=" + conf, "OSBC_SIPREC_SETTLE=0"}, env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("%s", out)
		}
		b, _ := os.ReadFile(calls) //nolint:gosec // a test file
		return string(b), err
	}
	if err := os.WriteFile(conf, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	// the helper first (the service asks it), then the service, and both must stay up
	got, err := run()
	want := "osbc-siprec check -config " + conf + "\nsystemctl restart osbc-dialog.service\nsystemctl restart osbc-siprec.service\n" +
		"systemctl is-active --quiet osbc-dialog.service\nsystemctl is-active --quiet osbc-siprec.service\n"
	if err != nil || got != want {
		t.Errorf("%v %q", err, got)
	}
	if _, err := run("DOWN=1"); err == nil {
		t.Error("a service that is not running succeeded")
	}
	if got, err = run("FAIL=1"); err == nil || strings.Contains(got, "systemctl") {
		t.Errorf("a bad configuration: %v %q", err, got)
	}
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	got, err = run()
	if want := "systemctl stop osbc-siprec.service osbc-dialog.service\n"; err != nil || got != want {
		t.Errorf("%v %q", err, got)
	}
}
