// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The MSRP relay (cmd/osbc-msrp, docs/MSRP.md) is built into the product image and stays inert until a configuration with the msrp section is installed.

func TestTheMSRPRelayUnitIsHardened(t *testing.T) {
	u := unitLines(readFile(t, "../sbc/osbc-msrp.service"))
	for _, want := range []string{
		"User=osbc-msrp", "Group=osbc-msrp", "ConditionPathExists=/etc/osbc-msrp/osbc.json", "ExecStart=/usr/sbin/osbc-msrp run -config /etc/osbc-msrp/osbc.json",
		"Restart=on-failure", "RestartPreventExitStatus=2", "UMask=0077", "LimitCORE=0",
		// the peers connect to the service addresses, on the relay's port (1024 and above), and the relay dials them: no address limit, no privileged port
		"SocketBindAllow=tcp:1024-65535", "SocketBindDeny=any",
		"ExecStartPre=+/usr/sbin/nft -f /usr/share/osbc/osbc-msrp-guard.nft", "ExecReload=+/usr/sbin/nft -f /usr/share/osbc/osbc-msrp-guard.nft",
		"After=network-online.target nftables.service firewalld.service osbc-firewall.service", "PartOf=nftables.service", "ReloadPropagatedFrom=nftables.service",
		"Requires=osbc-msrp.socket", "Sockets=osbc-msrp.socket", "StartLimitIntervalSec=0",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
		"ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectHostname=yes", "ProtectClock=yes", "ProtectProc=invisible", "ProcSubset=pid",
		"PrivateIPC=yes", "RemoveIPC=yes", "PrivateUsers=yes", "RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "RestrictRealtime=yes", "LockPersonality=yes",
		"MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM", "SystemCallArchitectures=native",
		// no unix sockets: the signalling service's control socket is one
		"RestrictAddressFamilies=AF_INET AF_INET6",
	} {
		if !u[want] {
			t.Errorf("osbc-msrp.service lacks %s", want)
		}
	}
	for line := range u {
		if strings.HasPrefix(line, "SupplementaryGroups=") || strings.HasPrefix(line, "ReadWritePaths=") || strings.HasPrefix(line, "IPAddressDeny=") {
			t.Errorf("more than it needs: %s", line)
		}
	}
}

func TestTheMSRPRelayIsInstalledInTheImage(t *testing.T) {
	c := readFile(t, "../sbc/Containerfile")
	for _, want := range []string{
		"./cmd/osbc-msrp", "/out/osbc-msrp", "packaging/sbc/osbc-msrp.service", "packaging/sbc/osbc-msrp.socket", "packaging/sbc/osbc-msrp-setup.service",
		"/usr/sbin/osbc-msrp", "/usr/lib/systemd/system/osbc-msrp.service", "/usr/lib/systemd/system/osbc-msrp.socket", "/usr/lib/systemd/system/osbc-msrp-setup.service",
		"COPY packaging/sbc/osbc-msrp-guard.nft /usr/share/osbc/osbc-msrp-guard.nft", "COPY packaging/sbc/osbc-msrp-setup /usr/sbin/osbc-msrp-setup",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
	if !regexp.MustCompile(`useradd --system --uid 258 --gid 258 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-msrp`).MatchString(c) {
		t.Error("the user osbc-msrp is not made, or has a group, a home or a shell")
	}
	if !regexp.MustCompile(`systemctl enable [^\n]*osbc-msrp\.service`).MatchString(c) || !regexp.MustCompile(`systemctl enable [^\n]*osbc-msrp\.socket`).MatchString(c) {
		t.Error("the units are not enabled (their condition keeps them from starting)")
	}
	if !regexp.MustCompile(`(?m)^d /etc/osbc-msrp 0750 root osbc-msrp -$`).MatchString(readFile(t, "../sbc/osbc-tmpfiles.conf")) {
		t.Error("osbc-tmpfiles.conf does not make /etc/osbc-msrp (root's, read by the service's group)")
	}
	s := readFile(t, "check-appliance.sh")
	if !regexp.MustCompile(`for b in [^\n]*osbc-msrp[^\n]*osbc-msrp-setup[^\n]*; do`).MatchString(s) || !regexp.MustCompile(`osbc-msrp\.service osbc-msrp\.socket`).MatchString(s) {
		t.Error("check-appliance.sh does not check the binaries and the units")
	}
}

// While the relay is down another local user could bind the control port and answer the signalling service in its place. A socket unit holds it.
func TestASocketUnitHoldsTheMSRPControlPort(t *testing.T) {
	sock := unitLines(readFile(t, "../sbc/osbc-msrp.socket"))
	for _, want := range []string{"ListenStream=127.0.0.1:8097", "FlushPending=yes", "TriggerLimitIntervalSec=0", "ConditionPathExists=/etc/osbc-msrp/osbc.json", "WantedBy=sockets.target",
		"ExecStartPre=/usr/sbin/nft -f /usr/share/osbc/osbc-msrp-guard.nft"} {
		if !sock[want] {
			t.Errorf("osbc-msrp.socket lacks %s", want)
		}
	}
	if sock["ReusePort=yes"] {
		t.Error("a port that is reused can be bound a second time")
	}
}

func TestOnlyTheSignallingServiceMayConnectToTheMSRPControlPort(t *testing.T) {
	u := unitLines(readFile(t, "../sbc/osbc-msrp-guard.nft"))
	for _, want := range []string{
		"table inet osbc_msrp", "delete table inet osbc_msrp", "table inet osbc_msrp {", "chain output {",
		"type filter hook output priority filter; policy accept;",
		`oifname "lo" tcp dport 8097 meta skuid != "kamailio" reject with tcp reset`,
	} {
		if !u[want] {
			t.Errorf("osbc-msrp-guard.nft lacks %s", want)
		}
	}
}

// The apply helper writes the relay's file; osbc-msrp-setup.service, which it starts, makes the units what it says.
func TestTheMSRPRelayIsSetUpByAUnitOfItsOwn(t *testing.T) {
	apply := unitLines(readFile(t, "../sbc/osbc-apply.service"))
	if !apply["SupplementaryGroups=osbc osbc-ha ngcp-rtpengine osbc-lost osbc-i3log osbc-msrp"] {
		t.Error("the helper cannot give a file to the relay's group")
	}
	for line := range apply {
		if strings.HasPrefix(line, "ReadWritePaths=") && !strings.Contains(line, " -/etc/osbc-msrp") {
			t.Errorf("the helper cannot write the relay's folder: %s", line)
		}
	}
	u := unitLines(readFile(t, "../sbc/osbc-msrp-setup.service"))
	for _, want := range []string{"Type=oneshot", "ExecStart=/usr/sbin/osbc-msrp-setup", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes"} {
		if !u[want] {
			t.Errorf("osbc-msrp-setup.service lacks %s", want)
		}
	}
	for line := range u {
		if strings.HasPrefix(line, "ReadWritePaths=") {
			t.Errorf("the set-up writes nothing itself: %s", line)
		}
	}
}

// The script, with a systemctl and an osbc-msrp that record what they were asked.
func TestTheMSRPSetupScript(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho "+name+" \"$@\" >>"+calls+"\n"+body), 0o755); err != nil { //nolint:gosec // a test stub
			t.Fatal(err)
		}
	}
	stub("systemctl", "")
	stub("osbc-msrp", `[ -z "$FAIL" ]`+"\n")
	conf := filepath.Join(dir, "osbc.json")
	run := func(env ...string) (string, error) {
		_ = os.Remove(calls)
		cmd := exec.Command("sh", "../sbc/osbc-msrp-setup") //nolint:noctx // a test
		cmd.Env = append([]string{"PATH=" + dir + ":/usr/bin:/bin", "OSBC_MSRP_BIN=" + filepath.Join(dir, "osbc-msrp"), "OSBC_MSRP_CONFIG=" + conf}, env...)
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
	// the port first: the signalling service must never call a port that nobody holds
	got, err := run()
	if want := "osbc-msrp check -config " + conf + "\nsystemctl start osbc-msrp.socket\nsystemctl restart osbc-msrp.service\n"; err != nil || got != want {
		t.Errorf("%v %q", err, got)
	}
	// a configuration the relay refuses fails the unit and touches nothing
	got, err = run("FAIL=1")
	if err == nil || strings.Contains(got, "systemctl") {
		t.Errorf("a bad configuration: %v %q", err, got)
	}
	// no configuration: the port is given up
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	got, err = run()
	if want := "systemctl stop osbc-msrp.socket osbc-msrp.service\n"; err != nil || got != want {
		t.Errorf("%v %q", err, got)
	}
	if _, err := os.Stat(conf); !errors.Is(err, os.ErrNotExist) {
		t.Error("the file came back")
	}
}
