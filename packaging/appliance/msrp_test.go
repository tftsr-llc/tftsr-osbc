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
		"User=osbc-msrp", "Group=osbc-msrp", "ConditionPathExists=/etc/osbc-msrp/osbc.json", "ExecStart=/usr/sbin/osbc-msrp run -config /etc/osbc-msrp/osbc.json -status /run/osbc-msrp/status.json", "RuntimeDirectory=osbc-msrp", "RuntimeDirectoryMode=0755",
		"Restart=on-failure", "RestartPreventExitStatus=2", "UMask=0077", "LimitCORE=0",
		// the sockets are the socket unit's: the relay binds nothing, and a relay that was taken over reaches no local service of the SBC
		"SocketBindDeny=any", "IPAddressDeny=localhost link-local",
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
		if strings.HasPrefix(line, "SupplementaryGroups=") || strings.HasPrefix(line, "ReadWritePaths=") || strings.HasPrefix(line, "SocketBindAllow=") {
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
	for _, want := range []string{"ListenStream=127.0.0.1:8097", "PartOf=nftables.service", "ReloadPropagatedFrom=nftables.service", "FlushPending=yes", "TriggerLimitIntervalSec=0", "ConditionPathExists=/etc/osbc-msrp/osbc.json", "WantedBy=sockets.target",
		"ExecStartPre=/usr/sbin/nft -f /usr/share/osbc/osbc-msrp-guard.nft"} {
		if !sock[want] {
			t.Errorf("osbc-msrp.socket lacks %s", want)
		}
	}
	if sock["ReusePort=yes"] {
		t.Error("a port that is reused can be bound a second time")
	}
}

// The guard table is the nftables ruleset's: when it is flushed the ports close with it, they do not stay open without the guard.
func TestTheSidecarSocketsCloseWithTheRuleset(t *testing.T) {
	for _, f := range []string{"osbc-lost.socket", "osbc-i3log.socket", "osbc-msrp.socket"} {
		if !unitLines(readFile(t, "../sbc/"+f))["PartOf=nftables.service"] {
			t.Errorf("%s stays open when nftables is stopped and its guard table is gone", f)
		}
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
	if !apply["SupplementaryGroups=osbc osbc-ha ngcp-rtpengine osbc-lost osbc-i3log osbc-msrp osbc-siprec osbc-cdr"] {
		t.Error("the helper cannot give a file to the relay's group")
	}
	for line := range apply {
		if strings.HasPrefix(line, "ReadWritePaths=") && !strings.Contains(line, " -/etc/osbc-msrp") {
			t.Errorf("the helper cannot write the relay's folder: %s", line)
		}
	}
	u := unitLines(readFile(t, "../sbc/osbc-msrp-setup.service"))
	for _, want := range []string{"Type=oneshot", "ExecStart=/usr/sbin/osbc-msrp-setup", "ReadWritePaths=/etc/systemd/system/osbc-msrp.socket.d", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes"} {
		if !u[want] {
			t.Errorf("osbc-msrp-setup.service lacks %s", want)
		}
	}
	if !strings.Contains(readFile(t, "../sbc/Containerfile"), "/etc/systemd/system/osbc-msrp.socket.d") {
		t.Error("the folder of the socket unit's drop-in is not made in the image")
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
	// is-active fails when the test says the relay did not stay up
	stub("systemctl", `[ "$1" = is-active ] && [ -n "$DOWN" ] && exit 3`+"\nexit 0\n")
	stub("osbc-msrp", `[ "$1" = dropin ] && [ -z "$FAIL" ] && printf '[Socket]\nListenStream=192.0.2.10:2855\n'; [ -z "$FAIL" ]`+"\n")
	conf, drop := filepath.Join(dir, "osbc.json"), filepath.Join(dir, "dropin")
	run := func(env ...string) (string, error) {
		_ = os.Remove(calls)
		cmd := exec.Command("sh", "../sbc/osbc-msrp-setup") //nolint:noctx // a test
		cmd.Env = append([]string{"PATH=" + dir + ":/usr/bin:/bin", "OSBC_MSRP_BIN=" + filepath.Join(dir, "osbc-msrp"), "OSBC_MSRP_CONFIG=" + conf, "OSBC_MSRP_DROPIN_DIR=" + drop, "OSBC_MSRP_SETTLE=0"}, env...)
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
	// the ports first (restarted: the listeners may have changed), then the service, which must stay up
	got, err := run()
	want := "osbc-msrp check -config " + conf + "\nosbc-msrp dropin -config " + conf + "\nsystemctl daemon-reload\nsystemctl restart osbc-msrp.socket\n" +
		"systemctl restart osbc-msrp.service\nsystemctl is-active --quiet osbc-msrp.service\n"
	if err != nil || got != want {
		t.Errorf("%v %q", err, got)
	}
	listen := filepath.Join(drop, "10-listen.conf")
	if b, err := os.ReadFile(listen); err != nil || !strings.Contains(string(b), "ListenStream=192.0.2.10:2855") { //nolint:gosec // a test file
		t.Errorf("%q %v", b, err)
	}
	// a service that did not stay up fails the unit, so the apply does not take the configuration as set up
	if _, err := run("DOWN=1"); err == nil {
		t.Error("a relay that is not running succeeded")
	}
	// a configuration the relay refuses fails the unit and leaves the drop-in as it was
	got, err = run("FAIL=1")
	if err == nil || strings.Contains(got, "systemctl") {
		t.Errorf("a bad configuration: %v %q", err, got)
	}
	if m, _ := filepath.Glob(filepath.Join(drop, "*")); len(m) != 1 {
		t.Errorf("left: %v", m)
	}
	if m, _ := filepath.Glob(filepath.Join(drop, ".*")); len(m) != 0 {
		t.Errorf("left: %v", m)
	}
	// no configuration: the ports are given up and the drop-in goes
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	got, err = run()
	if want := "systemctl stop osbc-msrp.socket osbc-msrp.service\nsystemctl daemon-reload\n"; err != nil || got != want {
		t.Errorf("%v %q", err, got)
	}
	if _, err := os.Stat(listen); !errors.Is(err, os.ErrNotExist) {
		t.Error("the drop-in is left")
	}
}
