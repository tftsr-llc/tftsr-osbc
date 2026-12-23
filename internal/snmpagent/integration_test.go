// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package snmpagent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
)

// The program runs on Linux and is asked by net-snmp of Rocky Linux with both MIB modules loaded, an implementation that is not ours. The modules are checked strictly
// first: any complaint of the parser about them fails the test.
func TestNetSNMPReadsTheAgentAndTheModules(t *testing.T) {
	ctx := context.Background()
	build := exec.CommandContext(ctx, "docker", "build", "-q", "-t", "osbc-snmptrapd:test", "-") // the image of internal/alarm's test
	build.Stdin = strings.NewReader("FROM rockylinux:9\nRUN dnf -y install net-snmp net-snmp-utils && dnf clean all\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("no image with net-snmp: %v %s", err, out)
	}
	dir, err := os.MkdirTemp(".", "snmp-run-") // inside the project: the container runtime shares that
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if dir, err = filepath.Abs(dir); err != nil {
		t.Fatal(err)
	}
	docs, err := filepath.Abs("../../docs")
	if err != nil {
		t.Fatal(err)
	}
	arch := "arm64"
	if out, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.Architecture}}").Output(); err == nil && strings.Contains(string(out), "x86_64") {
		arch = "amd64"
	}
	b := exec.CommandContext(ctx, "go", "build", "-o", filepath.Join(dir, "osbc-snmp"), "../../cmd/osbc-snmp") //nolint:gosec // a test: a path the test made
	b.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if out, err := b.CombinedOutput(); err != nil {
		t.Fatalf("building the agent: %v %s", err, out)
	}
	conf, err := Config{Listen: []string{"127.0.0.1"}, Port: 161, Sources: []string{"127.0.0.0/8"}, Users: []User{{Name: "nms", Auth: "sha256", AuthPassword: "authpassword", PrivPassword: "privpassword"}}}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "osbc.json"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 7
	if err := WriteSnapshot(filepath.Join(dir, "state.json"), Snapshot{Time: time.Now(), Product: "1.2.3", TakingCalls: "yes", Calls: &calls,
		Trunks: []Trunk{{Name: "carrier-a", State: "up"}}, Services: []Service{{Number: ServiceSignalling, State: "up"}}}); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("osbc-snmp-%d", time.Now().UnixNano())
	start := fmt.Sprintf("set -e; mkdir -p %s %s %s; install -m 0640 /conf/state.json %s; install -m 0640 /conf/osbc.json /etc/osbc-snmp.json; exec /conf/osbc-snmp run -config /etc/osbc-snmp.json",
		filepath.Dir(SnapshotFile), filepath.Dir(EngineFile), filepath.Dir(StatusFile), SnapshotFile)
	if out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--name", name, "-v", dir+":/conf:ro", "-v", docs+":/docs:ro", "osbc-snmptrapd:test", "sh", "-c", start).CombinedOutput(); err != nil { //nolint:gosec // a test: docker with arguments the test made
		t.Fatalf("starting the agent: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.CommandContext(ctx, "docker", "rm", "-f", name).Run() }) //nolint:gosec // a test: docker with arguments the test made
	in := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", append([]string{"exec", name}, args...)...).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
		return string(out), err
	}
	mibs := []string{"-M", "+/docs", "-m", "OSBC-ALARM-MIB:OSBC-STATUS-MIB"}
	out, err := in(append(append([]string{"snmptranslate"}, mibs...), "-Pew", "-Tp", "."+pen.Arc+"."+pen.Number)...)
	if err != nil || !strings.Contains(out, "osbcAlarmHeartbeat") || !strings.Contains(out, "osbcTrunkTable") {
		t.Fatalf("the modules are not read: %v %s", err, out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "/docs/") || strings.Contains(l, "Cannot find") || strings.Contains(l, "Did not find") || strings.Contains(l, "Unlinked") {
			t.Errorf("the parser complains: %s", l)
		}
	}
	user := []string{"-v3", "-l", "authPriv", "-u", "nms", "-a", "SHA-256", "-A", "authpassword", "-x", "AES", "-X", "privpassword", "-t", "2", "-r", "3"}
	ask := func(tool string, rest ...string) (string, error) {
		return in(append(append(append([]string{tool}, mibs...), user...), rest...)...)
	}
	walk, err := ask("snmpbulkwalk", "-OQ", "127.0.0.1", "."+pen.Arc+"."+pen.Number)
	logs, _ := exec.CommandContext(ctx, "docker", "logs", name).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
	if err != nil {
		t.Fatalf("the walk: %v %s\n%s", err, walk, logs)
	}
	for _, want := range []string{"OSBC-STATUS-MIB::osbcVersion.0 = 1.2.3", "OSBC-STATUS-MIB::osbcCallsUp.0 = 7", "carrier-a"} {
		if !strings.Contains(walk, want) {
			t.Errorf("the walk lacks %q:\n%s", want, walk)
		}
	}
	if strings.Contains(walk, "Wrong Type") {
		t.Errorf("a value is not of the type of the module:\n%s", walk)
	}
	// by number: the image has none of the standard modules; ifHCInOctets of the second interface counts its own traffic
	if out, err := ask("snmpbulkwalk", "-OnQ", "127.0.0.1", ".1.3.6.1.2.1"); err != nil || !strings.Contains(out, "\n.1.3.6.1.2.1.31.1.1.1.6.2 = ") || !strings.Contains(out, "\n.1.3.6.1.2.1.31.1.1.1.15.2 = ") {
		t.Errorf("the standard objects: %v %s", err, out)
	}
	if out, err := ask("snmpset", "127.0.0.1", ".1.3.6.1.2.1.1.5.0", "s", "x"); err == nil {
		t.Errorf("a SET was taken: %s", out)
	}
	if out, err := in("snmpget", "-v2c", "-c", "public", "-t", "1", "-r", "0", "127.0.0.1", ".1.3.6.1.2.1.1.1.0"); err == nil {
		t.Errorf("version 2c was answered: %s", out)
	}
}
