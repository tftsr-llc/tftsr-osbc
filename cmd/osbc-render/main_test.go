// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
)

const goodConfig = `{
  "listen": {"address": "192.0.2.10", "udp_port": 5060, "tcp_port": 5060},
  "rtpengine": {"socket": "udp:127.0.0.1:22222", "media_addresses": ["127.0.0.1"]},
  "trunks": [{"name": "carrier-a", "host": "203.0.113.5", "port": 5060, "transport": "udp"}],
  "routes": [{"name": "us", "prefix": "1", "trunk": "carrier-a"}]
}`

func run1(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func cfgFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "osbc.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRenderInstallsTheFiles(t *testing.T) {
	root := t.TempDir()
	code, out, errs := run1(t, "", "-config", cfgFile(t, goodConfig), "-root", root)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, p := range []string{"etc/kamailio/kamailio.cfg", "etc/kamailio/routes.cfg", "etc/kamailio/osbc-egress.js", "etc/sysconfig/kamailio"} {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if !strings.Contains(out, "kamailio.cfg") {
		t.Errorf("output does not list the changed files: %q", out)
	}
}

func TestRenderReadsTheConfigurationFromStandardInput(t *testing.T) {
	root := t.TempDir()
	if code, _, errs := run1(t, goodConfig, "-config", "-", "-root", root); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
}

func TestRenderRefusesAnInvalidConfigurationAndWritesNothing(t *testing.T) {
	root := t.TempDir()
	bad := strings.Replace(goodConfig, `"prefix": "1"`, `"prefix": "1\"; drop"`, 1)
	code, _, errs := run1(t, "", "-config", cfgFile(t, bad), "-root", root)
	if code != 1 || errs == "" {
		t.Fatalf("exit %d, stderr %q, want 1 and a message", code, errs)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("something was written: %v", entries)
	}
}

func TestRenderRefusesAMisspelledFieldRatherThanIgnoringIt(t *testing.T) {
	root := t.TempDir()
	typo := strings.Replace(goodConfig, `"routes"`, `"security": {"allowd_sources": ["10.0.0.0/8"]}, "routes"`, 1)
	if code, _, errs := run1(t, "", "-config", cfgFile(t, typo), "-root", root); code != 1 || !strings.Contains(errs, "allowd_sources") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}

func TestRenderRefusesTrailingDataAndHugeInput(t *testing.T) {
	root := t.TempDir()
	if code, _, _ := run1(t, "", "-config", cfgFile(t, goodConfig+goodConfig), "-root", root); code != 1 {
		t.Errorf("trailing document accepted: exit %d", code)
	}
	huge := goodConfig[:len(goodConfig)-1] + `, "pad": "` + strings.Repeat("a", 2<<20) + `"}`
	if code, _, _ := run1(t, "", "-config", cfgFile(t, huge), "-root", root); code != 1 {
		t.Errorf("a 2 MiB document was accepted: exit %d", code)
	}
}

func TestRenderNeedsAnExplicitRootAndConfig(t *testing.T) {
	if code, _, _ := run1(t, "", "-config", cfgFile(t, goodConfig)); code != 2 {
		t.Errorf("missing -root: exit %d, want 2", code)
	}
	if code, _, _ := run1(t, "", "-root", t.TempDir()); code != 2 {
		t.Errorf("missing -config: exit %d, want 2", code)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	root := t.TempDir()
	code, out, errs := run1(t, "", "-config", cfgFile(t, goodConfig), "-root", root, "-dry-run")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("dry run wrote %v", entries)
	}
	if !strings.Contains(out, "kamailio.cfg") {
		t.Errorf("dry run does not list the files: %q", out)
	}
}

func TestRenderRefusesExtraArgumentsAndUnknownFlags(t *testing.T) {
	root := t.TempDir()
	cfg := cfgFile(t, goodConfig)
	if code, _, _ := run1(t, "", "-config", cfg, "-root", root, "extra"); code != 2 {
		t.Errorf("extra argument: exit %d, want 2", code)
	}
	if code, _, _ := run1(t, "", "-config", cfg, "-root", root, "-nope"); code != 2 {
		t.Errorf("unknown flag: exit %d, want 2", code)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("something was written: %v", entries)
	}
}

// The packaged kamailio.service grants CAP_CHOWN (AmbientCapabilities), which would let the service user chown
// its own configuration back to itself. The image ships a drop-in that removes every capability and makes
// the file system read-only for the service except its run directory and the file of its resolver.
func TestTheServiceUnitIsHardened(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/osbc-hardening.conf")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		have[strings.TrimSpace(l)] = true
	}
	for _, want := range []string{"[Service]", "AmbientCapabilities=", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/run/kamailio -/var/lib/osbc-dns", "PrivateTmp=yes"} {
		if !have[want] {
			t.Errorf("the drop-in lacks %q", want)
		}
	}
	cf, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cf), "osbc-hardening.conf /usr/lib/systemd/system/kamailio.service.d/osbc-hardening.conf") {
		t.Error("the Containerfile does not install the drop-in next to the kamailio unit")
	}
}

// The template unit kamailio@.service (one instance per config) has the same capability and the same user; its
// drop-in differs only in the run directory, which that unit names per instance.
func TestTheInstanceUnitIsHardenedToo(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/osbc-hardening-instance.conf")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		have[strings.TrimSpace(l)] = true
	}
	for _, want := range []string{"[Service]", "AmbientCapabilities=", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/run/kamailio-%i -/var/lib/osbc-dns", "Environment=OSBC_DNS_INSTANCE=%i", "PrivateTmp=yes"} {
		if !have[want] {
			t.Errorf("the instance drop-in lacks %q", want)
		}
	}
	cf, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cf), "osbc-hardening-instance.conf /usr/lib/systemd/system/kamailio@.service.d/osbc-hardening.conf") {
		t.Error("the Containerfile does not install the instance drop-in next to kamailio@.service")
	}
}

const tlsKeyConfig = `{
  "listen": {"address": "192.0.2.10", "udp_port": 5060, "tcp_port": 5060, "tls_port": 5061, "tls_context": "server"},
  "tls_contexts": [{"name": "server", "certificate_file": "/etc/osbc/tls/server.crt", "private_key_file": "/etc/osbc/tls/server.key"}],
  "rtpengine": {"socket": "udp:127.0.0.1:22222", "media_addresses": ["127.0.0.1"]},
  "trunks": [{"name": "carrier-a", "host": "203.0.113.5", "port": 5060, "transport": "udp"}],
  "routes": [{"name": "us", "prefix": "1", "trunk": "carrier-a"}]
}`

// A private key others can read stops the install before any file is written; a dry run, which touches nothing, does not look.
func TestRenderRefusesAReadableTLSKeyAndWritesNothing(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/osbc/tls")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "server.key")
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o644); err != nil { //nolint:gosec // the test needs a key mode that is too open, then an allowed one
		t.Fatal(err)
	}
	code, _, errs := run1(t, "", "-config", cfgFile(t, tlsKeyConfig), "-root", root)
	if code != 1 || !strings.Contains(errs, "server.key") {
		t.Fatalf("exit %d, stderr %q: a world-readable key was accepted", code, errs)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/kamailio/kamailio.cfg")); err == nil {
		t.Error("files were installed despite the key")
	}
	if code, _, errs := run1(t, "", "-config", cfgFile(t, tlsKeyConfig), "-root", root, "-dry-run"); code != 0 {
		t.Errorf("a dry run must not look at the key: exit %d %s", code, errs)
	}
	if err := os.Chmod(key, 0o640); err != nil { //nolint:gosec // the test needs a key mode that is too open, then an allowed one
		t.Fatal(err)
	}
	if code, _, errs := run1(t, "", "-config", cfgFile(t, tlsKeyConfig), "-root", root); code != 0 {
		t.Errorf("a 0640 key was refused: exit %d %s", code, errs)
	}
}

// A damaged quiesce state must not keep the signalling service down: both units repair it before they start, as root, and start even
// if the repair fails.
func TestTheServiceUnitsRepairTheStateBeforeTheyStart(t *testing.T) {
	for _, name := range []string{"osbc-hardening.conf", "osbc-hardening-instance.conf"} {
		b, err := os.ReadFile("../../packaging/sbc/" + name) //nolint:gosec // one of two names of this test
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "\nExecStartPre=-+/usr/sbin/osbc-render -repair-state -root /\n") {
			t.Errorf("%s does not repair the state", name)
		}
	}
}

func TestRenderInstallsTheJournalRetentionAndSaysJournaldMustRestart(t *testing.T) {
	root := t.TempDir()
	with := func(v string) string {
		return strings.Replace(goodConfig, `"routes"`, `"logging": {"retention_days": `+v+`}, "routes"`, 1)
	}
	code, out, errs := run1(t, "", "-config", cfgFile(t, with("90")), "-root", root)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	b, err := os.ReadFile(filepath.Join(root, "etc/osbc-journal/retention_days")) //nolint:gosec // test path
	if err != nil || string(b) != "90\n" {
		t.Fatalf("%v %q", err, b)
	}
	if !strings.Contains(out, "systemctl start osbc-journal-retention.service") {
		t.Errorf("the output does not say journald reads its files only when it starts:\n%s", out)
	}
	if code, _, errs := run1(t, "", "-config", cfgFile(t, with("0")), "-root", t.TempDir()); code != 0 {
		t.Errorf("an empty value is the default: %s", errs)
	}
	if code, _, _ := run1(t, "", "-config", cfgFile(t, with("4000")), "-root", t.TempDir()); code == 0 {
		t.Error("4000 days was accepted")
	}
}

// A configuration with no route or rule for 911 is legal (the safety net carries the call) but the person who renders it is told, on the error output, and
// the exit status stays 0.
func TestRenderWarnsWhenNoRouteIsWrittenFor911(t *testing.T) {
	// the trunks say where their audio comes from; with no interfaces section the warning about the open media ports is printed all the same, and left out here
	stated := strings.Replace(goodConfig, `"transport": "udp"}]`, `"transport": "udp", "media_from_sip_addresses": true}]`, 1)
	render := func(config string) (int, string) {
		code, _, errs := run1(t, "", "-config", cfgFile(t, config), "-root", t.TempDir(), "-dry-run")
		var lines []string
		for _, l := range strings.Split(errs, "\n") {
			if l != "" && !strings.Contains(l, "no interfaces section") {
				lines = append(lines, l)
			}
		}
		return code, strings.Join(lines, "\n")
	}
	if code, errs := render(stated); code != 0 || errs != "" {
		t.Errorf("exit %d, one trunk leaves nothing to choose: %q", code, errs)
	}
	two := strings.Replace(stated, `true}]`, `true}, {"name": "pbx", "host": "203.0.113.6", "port": 5060, "transport": "udp", "media_from_sip_addresses": true}]`, 1)
	code, errs := render(two)
	if code != 0 || !strings.Contains(errs, "warning:") || !strings.Contains(errs, "911") {
		t.Errorf("exit %d, want 0 with a warning about 911 on stderr: %q", code, errs)
	}
	routed := strings.Replace(two, `{"name": "us", "prefix": "1", "trunk": "carrier-a"}`, `{"name": "sos", "prefix": "911", "trunk": "carrier-a"}`, 1)
	if code, errs := render(routed); code != 0 || strings.Contains(errs, "warning") {
		t.Errorf("exit %d, no warning wanted when 911 has a route: %q", code, errs)
	}
}
