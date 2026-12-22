// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // fixed paths of the repository
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantLines(t *testing.T, path string, want ...string) map[string]bool {
	t.Helper()
	u := unitLines(readFile(t, path))
	for _, w := range want {
		if !u[w] {
			t.Errorf("%s lacks %s", path, w)
		}
	}
	return u
}

func TestTheLoggingServiceUnitIsHardened(t *testing.T) {
	u := wantLines(t, "../sbc/osbc-i3log.service",
		"User=osbc-i3log", "Group=osbc-i3log", "ConditionPathExists=/etc/osbc-i3log/osbc.json", "ExecStart=/usr/sbin/osbc-i3log run",
		"Requires=osbc-i3log.socket", "Sockets=osbc-i3log.socket", "Restart=on-failure", "RestartPreventExitStatus=2", "StartLimitIntervalSec=0",
		"StateDirectory=osbc-i3log", "StateDirectoryMode=0700", "RuntimeDirectory=osbc-i3log", "RuntimeDirectoryMode=0755", "UMask=0077", "LimitCORE=0",
		"ExecStartPre=+/usr/sbin/nft -f /usr/share/osbc/osbc-i3log-guard.nft", "PartOf=nftables.service", "ReloadPropagatedFrom=nftables.service",
		"ExecReload=+/usr/sbin/nft -f /usr/share/osbc/osbc-i3log-guard.nft",
		"IPAddressDeny=localhost link-local", "SocketBindDeny=any",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
		"PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
		"ProtectHostname=yes", "ProtectClock=yes", "ProtectProc=invisible", "ProcSubset=pid", "PrivateIPC=yes", "RemoveIPC=yes", "PrivateUsers=yes",
		"RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "RestrictRealtime=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
		"SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM", "SystemCallArchitectures=native", "RestrictAddressFamilies=AF_INET AF_INET6")
	for line := range u {
		if strings.HasPrefix(line, "SupplementaryGroups=") || strings.HasPrefix(line, "ReadWritePaths=") {
			t.Errorf("more than it needs: %s", line)
		}
	}
}

// The socket unit holds the port, so no other local user can take it while the service is down and receive the copies; only the signalling service may send to it.
func TestTheLoggingPortIsHeldAndOnlyTheSBCsOwnServicesSendToIt(t *testing.T) {
	s := wantLines(t, "../sbc/osbc-i3log.socket", "ListenDatagram=127.0.0.1:8097", "ReceiveBuffer=8M", "FlushPending=yes", "TriggerLimitIntervalSec=0",
		"ConditionPathExists=/etc/osbc-i3log/osbc.json", "WantedBy=sockets.target", "ExecStartPre=/usr/sbin/nft -f /usr/share/osbc/osbc-i3log-guard.nft")
	if s["ReusePort=yes"] {
		t.Error("a port that is reused can be bound a second time")
	}
	wantLines(t, "../sbc/osbc-i3log-guard.nft", "table inet osbc_i3log", "delete table inet osbc_i3log", "table inet osbc_i3log {", "chain output {",
		"type filter hook output priority filter; policy accept;", `oifname "lo" udp dport 8097 meta skuid != { "kamailio", "osbc-lost" } reject`)
}

func TestTheLoggingServiceIsSetUpByAUnitOfItsOwn(t *testing.T) {
	wantLines(t, "../sbc/osbc-i3log-setup.service", "Type=oneshot", "ExecStart=/usr/sbin/osbc-i3log-setup", "CapabilityBoundingSet=",
		"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"PrivateNetwork=yes", "IPAddressDeny=any", "RestrictAddressFamilies=AF_UNIX")
	apply := unitLines(readFile(t, "../sbc/osbc-apply.service"))
	if !apply["SupplementaryGroups=osbc osbc-ha ngcp-rtpengine osbc-lost osbc-i3log osbc-msrp osbc-siprec osbc-cdr"] {
		t.Error("the helper cannot give a file to the logging service's group")
	}
	for line := range apply {
		if strings.HasPrefix(line, "ReadWritePaths=") && !strings.Contains(line, " -/etc/osbc-i3log") {
			t.Errorf("the helper cannot write the service's folder: %s", line)
		}
	}
}

func TestTheLoggingServiceIsInstalledInTheImage(t *testing.T) {
	c := readFile(t, "../sbc/Containerfile")
	for _, want := range []string{"./cmd/osbc-i3log", "/out/osbc-i3log", "packaging/sbc/osbc-i3log.service", "packaging/sbc/osbc-i3log.socket",
		"packaging/sbc/osbc-i3log-setup.service", "COPY packaging/sbc/osbc-i3log-setup /usr/sbin/osbc-i3log-setup",
		"COPY packaging/sbc/osbc-i3log-guard.nft /usr/share/osbc/osbc-i3log-guard.nft", "/usr/sbin/osbc-i3log",
		"/usr/lib/systemd/system/osbc-i3log.service", "/usr/lib/systemd/system/osbc-i3log.socket"} {
		if !strings.Contains(c, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
	if !strings.Contains(c, "useradd --system --uid 257 --gid 257 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-i3log") {
		t.Error("the user osbc-i3log is not made, or has a group, a home or a shell")
	}
	for _, unit := range []string{`osbc-i3log\.service`, `osbc-i3log\.socket`} {
		if !regexp.MustCompile(`systemctl enable [^\n]*` + unit).MatchString(c) {
			t.Errorf("%s is not enabled", unit)
		}
	}
	if !regexp.MustCompile(`(?m)^d /etc/osbc-i3log 0750 root osbc-i3log -$`).MatchString(readFile(t, "../sbc/osbc-tmpfiles.conf")) {
		t.Error("osbc-tmpfiles.conf does not make /etc/osbc-i3log")
	}
	s := readFile(t, "check-appliance.sh")
	for _, want := range []string{"osbc-i3log", "osbc-i3log.service", "osbc-i3log.socket", "osbc-i3log-setup"} {
		if !strings.Contains(s, want) {
			t.Errorf("check-appliance.sh does not check %s", want)
		}
	}
}

// The set-up script, with a systemctl and an osbc-i3log that record what they were asked.
func TestTheLoggingSetupScript(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho "+name+" \"$@\" >>"+calls+"\n"+body), 0o755); err != nil { //nolint:gosec // a test stub
			t.Fatal(err)
		}
	}
	stub("systemctl", "")
	stub("osbc-i3log", `[ -z "$FAIL" ]`+"\n")
	conf := filepath.Join(dir, "osbc.json")
	run := func(env ...string) (string, error) {
		_ = os.Remove(calls)
		cmd := exec.Command("sh", "../sbc/osbc-i3log-setup") //nolint:noctx // a test
		cmd.Env = append(os.Environ(), append([]string{"PATH=" + dir + ":" + os.Getenv("PATH"), "OSBC_I3LOG_BIN=" + filepath.Join(dir, "osbc-i3log"), "OSBC_I3LOG_CONFIG=" + conf, "OSBC_I3LOG_SETTLE=0"}, env...)...)
		out, err := cmd.CombinedOutput()
		b, _ := os.ReadFile(calls) //nolint:gosec // the test's own file
		t.Logf("%s", out)
		return string(b), err
	}
	if got, err := run(); err != nil || got != "systemctl stop osbc-i3log.socket osbc-i3log.service\n" {
		t.Errorf("without a configuration: %v %q", err, got)
	}
	if err := os.WriteFile(conf, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := "osbc-i3log check -config " + conf + " -tls-dir " + dir + "\nsystemctl start osbc-i3log.socket\nsystemctl restart osbc-i3log.service\nsystemctl is-active --quiet osbc-i3log.service\n"
	if got, err := run(); err != nil || got != want {
		t.Errorf("with a configuration: %v %q, want %q", err, got, want)
	}
	// a service that ended right after it was started fails the set-up, and with it the apply
	stub("systemctl", `[ "$1" != is-active ]`+"\n")
	if _, err := run(); err == nil {
		t.Error("a service that did not stay up passed")
	}
	stub("systemctl", "")
	if got, err := run("FAIL=1"); err == nil || strings.Contains(got, "systemctl") {
		t.Errorf("a configuration the service refuses: %v %q", err, got)
	}
}

// A service that crashes is started again after RestartSec: the set-up looks later than that, or it can find the new instance briefly running.
func TestTheLoggingSetupWaitsLongerThanARestart(t *testing.T) {
	restart := regexp.MustCompile(`(?m)^RestartSec=(\d+)s$`).FindStringSubmatch(readFile(t, "../sbc/osbc-i3log.service"))
	settle := regexp.MustCompile(`OSBC_I3LOG_SETTLE:-(\d+)\}`).FindStringSubmatch(readFile(t, "../sbc/osbc-i3log-setup"))
	if restart == nil || settle == nil {
		t.Fatal("no RestartSec or no settle time")
	}
	r, _ := strconv.Atoi(restart[1])
	s, _ := strconv.Atoi(settle[1])
	if s <= r {
		t.Errorf("the set-up looks after %d s, the service is restarted after %d s", s, r)
	}
}
