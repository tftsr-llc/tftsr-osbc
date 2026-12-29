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

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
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
		"IPAddressDeny=any", "IPAddressAllow=localhost", "SocketBindAllow=tcp:8095", "SocketBindAllow=tcp:8096", "SocketBindDeny=any",
		// only the signalling service may connect to the routing port: the rule is loaded before the service, which does not start without it
		"ExecStartPre=+/usr/sbin/nft -f /usr/share/osbc/osbc-lost-guard.nft", "ExecReload=+/usr/sbin/nft -f /usr/share/osbc/osbc-lost-guard.nft",
		"After=network-online.target nftables.service firewalld.service osbc-firewall.service", "PartOf=nftables.service", "ReloadPropagatedFrom=nftables.service",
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
	c := imageText(t)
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

// While the sidecar is down another local user could bind its port, receive the location of a caller and answer with a trunk. A socket unit holds the port
// for as long as the SBC has a configuration for the sidecar, whatever becomes of the service.
func TestASocketUnitHoldsTheRoutingPort(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	sock := unitLines(read("../sbc/osbc-lost.socket"))
	// FlushPending and no limits: a service that cannot start must not make systemd close the socket (which would free the port) or spin on the waiting connection
	for _, want := range []string{"ListenStream=127.0.0.1:8095", "FlushPending=yes", "TriggerLimitIntervalSec=0", "ConditionPathExists=/etc/osbc-lost/osbc.json", "WantedBy=sockets.target"} {
		if !sock[want] {
			t.Errorf("osbc-lost.socket lacks %s", want)
		}
	}
	if sock["ReusePort=yes"] {
		t.Error("a port that is reused can be bound a second time")
	}
	service := unitLines(read("../sbc/osbc-lost.service"))
	for _, want := range []string{"Requires=osbc-lost.socket", "StartLimitIntervalSec=0", "Sockets=osbc-lost.socket"} {
		if !service[want] {
			t.Errorf("osbc-lost.service lacks %s", want)
		}
	}
	c := imageText(t)
	if !strings.Contains(c, "packaging/sbc/osbc-lost.socket") || !strings.Contains(c, "/usr/lib/systemd/system/osbc-lost.socket") || !regexp.MustCompile(`systemctl enable [^\n]*osbc-lost\.socket`).MatchString(c) {
		t.Error("the socket unit is not installed and enabled in the image")
	}
	if !strings.Contains(read("check-appliance.sh"), "osbc-lost.socket") {
		t.Error("check-appliance.sh does not check the socket unit")
	}
}

func TestOnlyTheSignallingServiceMayConnectToTheRoutingPort(t *testing.T) {
	b, err := os.ReadFile("../sbc/osbc-lost-guard.nft")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for l := range unitLines(string(b)) {
		lines = append(lines, l)
	}
	u := unitLines(string(b))
	// a table of its own, made again as a whole (the interface firewall, absent without interfaces, is not touched)
	for _, want := range []string{
		"table inet osbc_lost", "delete table inet osbc_lost", "table inet osbc_lost {", "chain output {",
		"type filter hook output priority filter; policy accept;",
		`oifname "lo" tcp dport 8095 meta skuid != "kamailio" reject with tcp reset`,
	} {
		if !u[want] {
			t.Errorf("osbc-lost-guard.nft lacks %s (has %q)", want, lines)
		}
	}
	c, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(c), "COPY packaging/sbc/osbc-lost-guard.nft /usr/share/osbc/osbc-lost-guard.nft") {
		t.Error("the rule is not in the image")
	}
}

// The apply helper writes the sidecar's files; osbc-lost-setup.service, which it starts, makes the unit what they say.
func TestTheLoSTSidecarIsSetUpByAUnitOfItsOwn(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	apply := unitLines(read("../sbc/osbc-apply.service"))
	if !apply["SupplementaryGroups=osbc osbc-ha ngcp-rtpengine osbc-lost osbc-i3log osbc-msrp osbc-siprec osbc-cdr osbc-snmp kamailio"] {
		t.Error("the helper cannot give a file to the sidecar's group")
	}
	for line := range apply {
		if strings.HasPrefix(line, "ReadWritePaths=") && (!strings.Contains(line, " -/etc/osbc-lost") || strings.Contains(line, "/etc/systemd")) {
			t.Errorf("the helper writes the sidecar's folder and no unit file: %s", line)
		}
	}
	u := unitLines(read("../sbc/osbc-lost-setup.service"))
	for _, want := range []string{
		"Type=oneshot", "ExecStart=/usr/sbin/osbc-lost-setup", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict",
		"ReadWritePaths=/etc/systemd/system/osbc-lost.service.d", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
	} {
		if !u[want] {
			t.Errorf("osbc-lost-setup.service lacks %s", want)
		}
	}
	c := imageText(t)
	for _, want := range []string{"packaging/sbc/osbc-lost-setup.service", "COPY packaging/sbc/osbc-lost-setup /usr/sbin/osbc-lost-setup", "/etc/systemd/system/osbc-lost.service.d"} {
		if !strings.Contains(c, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
	if !strings.Contains(read("check-appliance.sh"), "osbc-lost-setup") {
		t.Error("check-appliance.sh does not check the setup")
	}
	if !strings.Contains(read("../rpms.list"), "kamailio kamailio-http_client-6.1.5-0.el9.rocky") {
		t.Error("the module that calls the sidecar is not installed, pinned")
	}
}

// The script, with a systemctl and an osbc-lost that record what they were asked.
func TestTheLoSTSetupScript(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho "+name+" \"$@\" >>"+calls+"\n"+body), 0o755); err != nil { //nolint:gosec // a test stub
			t.Fatal(err)
		}
	}
	stub("systemctl", "")
	stub("osbc-lost", `[ "$1" = dropin ] && [ -z "$FAIL" ] && printf '[Service]\nIPAddressAllow=198.51.100.50\n'; [ -z "$FAIL" ]`+"\n")
	conf, drop := filepath.Join(dir, "osbc.json"), filepath.Join(dir, "dropin")
	run := func(env ...string) (string, error) {
		_ = os.Remove(calls)
		cmd := exec.Command("sh", "../sbc/osbc-lost-setup") //nolint:noctx // a test
		cmd.Env = append([]string{"PATH=" + dir + ":/usr/bin:/bin", "OSBC_LOST_BIN=" + filepath.Join(dir, "osbc-lost"), "OSBC_LOST_CONFIG=" + conf, "OSBC_LOST_DROPIN_DIR=" + drop}, env...)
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
	got, err := run()
	if want := "osbc-lost check -config " + conf + "\nosbc-lost dropin -config " + conf + "\nsystemctl daemon-reload\nsystemctl start osbc-lost.socket\nsystemctl restart osbc-lost.service\n"; err != nil || got != want {
		t.Errorf("%v %q", err, got)
	}
	servers := filepath.Join(drop, "10-servers.conf")
	if b, err := os.ReadFile(servers); err != nil || !strings.Contains(string(b), "IPAddressAllow=198.51.100.50") { //nolint:gosec // a test file
		t.Errorf("%q %v", b, err)
	}
	// a configuration the sidecar refuses fails the unit and leaves the drop-in as it was
	if _, err := run("FAIL=1"); err == nil {
		t.Error("a bad configuration succeeded")
	}
	if m, _ := filepath.Glob(filepath.Join(drop, "*")); len(m) != 1 {
		t.Errorf("left: %v", m)
	}
	if m, _ := filepath.Glob(filepath.Join(drop, ".*")); len(m) != 0 {
		t.Errorf("left: %v", m)
	}
	// no configuration: the port is given up and the drop-in goes
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	got, err = run()
	if want := "systemctl stop osbc-lost.socket osbc-lost.service\nsystemctl daemon-reload\n"; err != nil || got != want {
		t.Errorf("%v %q", err, got)
	}
	if _, err := os.Stat(servers); !errors.Is(err, os.ErrNotExist) {
		t.Error("the drop-in is left")
	}
}
