// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
)

// Every MIB module is in the package and on the medium, and the checks of a release refuse the enterprise number of the documentation.
func TestTheMIBModulesReachTheCustomer(t *testing.T) {
	c := imageText(t)
	for _, m := range mib.Modules() {
		if want := "COPY docs/" + m.File() + " /usr/share/osbc/mibs/" + m.File(); !strings.Contains(c, want) {
			t.Errorf("the image lacks %q", want)
		}
	}
	cf := readFile(t, "../sbc/Containerfile")
	for _, m := range mib.Modules() {
		if !regexp.MustCompile(`(?m)^COPY .*\bdocs/` + m.File() + `\b.* /build/tree/docs/$`).MatchString(cf) {
			t.Errorf("packaging/sbc/Containerfile does not give %s to the package", m.File())
		}
	}
	iso := readFile(t, "../iso/build.sh")
	if !strings.Contains(iso, `go run ./cmd/osbc-snmp mibs -dir "$out/medium/mibs" ${SIGN_VAULT_KEY:+-release}`) || !strings.Contains(iso, `-e "OSBC_DOCUMENTATION_NUMBER=$documentation_number"`) {
		t.Error("the medium has no MIB modules, or a release of it is not refused with the documentation number")
	}
	chk := readFile(t, "check-appliance.sh")
	for _, want := range []string{`" product_mibs`, `" product_enterprise_number`, `enterprises[[:space:]]+32473`} {
		if !strings.Contains(chk, want) {
			t.Errorf("check-appliance.sh lacks %s", want)
		}
	}
}

// The agent is on a port of the network: a user of its own, one capability, no other group, and nothing of the secrets of the SBC in its view.
func TestTheSNMPAgentIsHardened(t *testing.T) {
	u := wantLines(t, "../sbc/osbc-snmp.service",
		"User=osbc-snmp", "Group=osbc-snmp", "ConditionPathExists=/etc/osbc-snmp/osbc.json", "ExecStart=/usr/sbin/osbc-snmp run -config /etc/osbc-snmp/osbc.json",
		"StateDirectory=osbc-snmp", "StateDirectoryMode=0700", "RuntimeDirectory=osbc-snmp-agent", "RuntimeDirectoryMode=0755", "UMask=0077",
		"Restart=on-failure", "RestartPreventExitStatus=2", "LimitCORE=0", "MemorySwapMax=0", "MemoryMax=128M", "CPUWeight=20",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "AmbientCapabilities=CAP_NET_BIND_SERVICE", "NoNewPrivileges=yes", "SystemCallFilter=@system-service adjtimex", "SystemCallErrorNumber=EPERM", "SystemCallArchitectures=native",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectHostname=yes",
		"ProtectProc=invisible", "RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "RestrictRealtime=yes", "LockPersonality=yes", "PrivateIPC=yes", "RemoveIPC=yes", "MemoryDenyWriteExecute=yes",
		"RestrictAddressFamilies=AF_INET AF_INET6", "WantedBy=multi-user.target")
	hidden := ""
	for line := range u {
		if strings.HasPrefix(line, "SupplementaryGroups=") || strings.HasPrefix(line, "ReadWritePaths=") || strings.HasPrefix(line, "ExecStartPre=") {
			t.Errorf("more than it needs: %s", line)
		}
		if strings.HasPrefix(line, "InaccessiblePaths=") {
			hidden = line + " "
		}
	}
	for _, p := range []string{"/etc/osbc", "/etc/osbc-snmp-keys", "/etc/osbc-ha", "/etc/osbc-api", "/etc/kamailio", "/var/lib/osbc", "/run/kamailio"} {
		if !strings.Contains(hidden, "-"+p+" ") {
			t.Errorf("the agent sees %s", p)
		}
	}
}

func TestTheSNMPAgentIsInstalledAndSetUp(t *testing.T) {
	c := imageText(t)
	for _, want := range []string{"/usr/sbin/osbc-snmp", "COPY packaging/sbc/osbc-snmp-setup /usr/sbin/osbc-snmp-setup", "/usr/lib/systemd/system/osbc-snmp.service", "/usr/lib/systemd/system/osbc-snmp-setup.service",
		"useradd --system --uid 263 --gid 263 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin osbc-snmp"} {
		if !strings.Contains(c, want) {
			t.Errorf("the image lacks %q", want)
		}
	}
	if !regexp.MustCompile(`systemctl enable [^\n]*osbc-snmp\.service`).MatchString(c) {
		t.Error("the unit is not enabled")
	}
	tmp := readFile(t, "../sbc/osbc-tmpfiles.conf")
	for _, want := range []string{"\nd /etc/osbc-snmp-keys 0700 root root -\n", "\nd /etc/osbc-snmp 0750 root osbc-snmp -\n", "\nd /run/osbc-snmp 2750 osbc osbc-snmp -\n"} {
		if !strings.Contains(tmp, want) {
			t.Errorf("osbc-tmpfiles.conf lacks %s", strings.TrimSpace(want))
		}
	}
	for file, path := range map[string]string{"osbc-apply.service": "-/etc/osbc-snmp", "osbc-api.service": "-/run/osbc-snmp", "osbc-files.service": "-/etc/osbc-snmp-keys"} {
		ok := false
		for line := range unitLines(readFile(t, "../sbc/"+file)) {
			ok = ok || strings.HasPrefix(line, "ReadWritePaths=") && strings.Contains(line+" ", " "+path+" ")
		}
		if !ok {
			t.Errorf("%s cannot write %s", file, path)
		}
	}
	s := readFile(t, "check-appliance.sh")
	if !strings.Contains(s, " osbc-snmp osbc-snmp-setup;") || !strings.Contains(s, " osbc-snmp.service ") {
		t.Error("check-appliance.sh does not check the binaries and the unit")
	}
}

// The script, with a systemctl and an osbc-snmp that record what they were asked.
func TestTheSNMPSetupScript(t *testing.T) {
	dir := t.TempDir()
	calls, conf := filepath.Join(dir, "calls"), filepath.Join(dir, "osbc.json")
	for name, body := range map[string]string{"systemctl": "[ \"$1\" = is-active ] && [ -n \"$DOWN\" ] && exit 3\nexit 0\n", "osbc-snmp": "[ -z \"$FAIL\" ]\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho "+name+" \"$@\" >>"+calls+"\n"+body), 0o755); err != nil { //nolint:gosec // a test stub
			t.Fatal(err)
		}
	}
	run := func(env ...string) (string, error) {
		_ = os.Remove(calls)
		cmd := exec.CommandContext(t.Context(), "sh", "../sbc/osbc-snmp-setup")
		cmd.Env = append([]string{"PATH=" + dir + ":/usr/bin:/bin", "OSBC_SNMP_BIN=" + filepath.Join(dir, "osbc-snmp"), "OSBC_SNMP_CONFIG=" + conf, "OSBC_SNMP_SETTLE=0"}, env...)
		err := cmd.Run()
		b, _ := os.ReadFile(calls) //nolint:gosec // a test file
		return string(b), err
	}
	if got, err := run(); err != nil || got != "systemctl stop osbc-snmp.service\n" {
		t.Errorf("without a configuration: %q %v", got, err)
	}
	if err := os.WriteFile(conf, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := "osbc-snmp check -config " + conf + "\n"
	if got, err := run(); err != nil || got != check+"systemctl restart osbc-snmp.service\nsystemctl is-active --quiet osbc-snmp.service\n" {
		t.Errorf("%q %v", got, err)
	}
	// an agent that goes on with the old users and passwords, and a status that is current, would hide that the new ones are not in effect
	if got, err := run("FAIL=1"); err == nil || got != check+"systemctl stop osbc-snmp.service\n" {
		t.Errorf("a configuration the agent refuses: %q %v", got, err)
	}
	if _, err := run("DOWN=1"); err == nil {
		t.Error("an agent that does not stay up is no error")
	}
}

// Going back to a release without the agent, or removing the package, leaves no file with its passwords, and no agent that goes on with them.
func TestAReleaseWithoutTheAgentLeavesNoPasswords(t *testing.T) {
	spec := readFile(t, "../osbc/osbc.spec")
	_, body, ok := strings.Cut(spec, "\n%postun\n")
	body, _, ok2 := strings.Cut(body, "\n%")
	if !ok || !ok2 {
		t.Fatal("osbc.spec has no scriptlet after a removal")
	}
	dir := t.TempDir()
	bin, calls := filepath.Join(dir, "usr/sbin/osbc-snmp"), filepath.Join(dir, "calls")
	files := []string{"etc/osbc-snmp/osbc.json", "var/lib/osbc-apply/osbc-snmp.json.sha256"}
	kept := "etc/osbc-snmp-keys/a.secret" // what the operator uploaded is theirs, and is needed when they go forward again
	write := func(name string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\necho \"$@\" >>"+calls+"\nexit 5\n"), 0o755); err != nil { //nolint:gosec // a test stub
		t.Fatal(err)
	}
	run := func(there bool) (left int, asked string) {
		t.Helper()
		for _, f := range append([]string{kept, "usr/sbin/osbc-snmp"}, files...) {
			write(f)
		}
		if !there {
			_ = os.Remove(bin)
		}
		_ = os.Remove(calls)
		script := regexp.MustCompile(`/(usr/sbin/osbc-snmp|etc/osbc-snmp|var/lib/osbc-apply)\b`).ReplaceAllString(body, dir+"/$1")
		cmd := exec.CommandContext(t.Context(), "sh", "-e", "-c", script, "sh", "1") //nolint:gosec // the script of this repository
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		for _, f := range files {
			if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
				left++
			}
		}
		if _, err := os.Stat(filepath.Join(dir, kept)); err != nil {
			t.Error("the uploaded files are gone")
		}
		b, _ := os.ReadFile(calls) //nolint:gosec // a test file
		return left, string(b)
	}
	if left, asked := run(true); left != len(files) || asked != "" {
		t.Errorf("a release with the agent: %d files are left, %q", left, asked)
	}
	if left, asked := run(false); left != 0 || !strings.Contains(asked, "stop osbc-snmp.service") {
		t.Errorf("a release without the agent: %d files are left, %q", left, asked)
	}
}
