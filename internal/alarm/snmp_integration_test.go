// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package alarm

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The notifications are read by net-snmp's snmptrapd, an implementation that is not ours: authenticated with each protocol, encrypted or not.
// (RFC 3414's vector checks the key derivation; this checks the message, the authentication parameter and the encryption against a real receiver.)
func TestSnmptrapdReadsTheNotifications(t *testing.T) {
	build := exec.CommandContext(context.Background(), "docker", "build", "-q", "-t", "osbc-snmptrapd:test", "-")
	build.Stdin = strings.NewReader("FROM rockylinux:9\nRUN dnf -y install net-snmp net-snmp-utils && dnf clean all\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("no image with snmptrapd: %v %s", err, out)
	}
	// a directory inside the project: the container runtime shares that, and may not share the system's temporary directory
	dir, err := os.MkdirTemp(".", "snmptrapd-run-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	snmpFiles(t, dir) // auth.pw and priv.pw
	engine := "80007ed905010203040506"
	type combo struct {
		user, auth, snmpAuth string
		priv                 bool
	}
	combos := []combo{{"u-sha1-aes", "sha1", "SHA", true}, {"u-sha224-aes", "sha224", "SHA-224", true}, {"u-sha256-aes", "sha256", "SHA-256", true},
		{"u-sha384-aes", "sha384", "SHA-384", true}, {"u-sha512-aes", "sha512", "SHA-512", true}, {"u-sha256-none", "sha256", "SHA-256", false}}
	var conf bytes.Buffer
	for _, c := range combos {
		priv := ""
		if c.priv {
			priv = " AES privpassword"
		}
		fmt.Fprintf(&conf, "createUser -e 0x%s %s %s authpassword%s\nauthUser log %s\n", engine, c.user, c.snmpAuth, priv, c.user)
	}
	_ = writeFile(t, dir, "snmptrapd.conf", conf.String())
	name := fmt.Sprintf("osbc-snmptrapd-%d", time.Now().UnixNano())
	run := exec.CommandContext(context.Background(), "docker", "run", "-d", "--rm", "--name", name, "-v", dir+":/conf:ro", //nolint:gosec // a test: docker with arguments the test made
		"osbc-snmptrapd:test", "snmptrapd", "-f", "-Lo", "-n", "-c", "/conf/snmptrapd.conf", "udp:162")
	if out, err := run.CombinedOutput(); err != nil {
		t.Skipf("cannot start snmptrapd: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.CommandContext(context.Background(), "docker", "rm", "-f", name).Run() }) //nolint:gosec // a test: docker with arguments the test made
	// the sender runs in a container that shares the receiver's network (the host cannot reach a container's address)
	arch := "arm64"
	if out, err := exec.CommandContext(context.Background(), "docker", "info", "--format", "{{.Architecture}}").Output(); err == nil && strings.Contains(string(out), "x86_64") {
		arch = "amd64"
	}
	bin := filepath.Join(dir, "snmpsend")
	b := exec.CommandContext(context.Background(), "go", "build", "-o", bin, "../../test/snmpsend") //nolint:gosec // a test: docker with arguments the test made
	b.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if out, err := b.CombinedOutput(); err != nil {
		t.Fatalf("building the sender: %v %s", err, out)
	}
	time.Sleep(3 * time.Second)
	send := func(c combo, authFile, detail string) {
		t.Helper()
		args := []string{"run", "--rm", "--network", "container:" + name, "-v", dir + ":/conf", "osbc-snmptrapd:test", "/conf/snmpsend", "-addr", "127.0.0.1:162", "-user", c.user, "-auth", c.auth,
			"-auth-file", authFile, "-engine", engine, "-state", "/tmp/state.json", "-detail", detail}
		if c.priv {
			args = append(args, "-priv-file", "/conf/priv.pw")
		}
		if out, err := exec.CommandContext(context.Background(), "docker", args...).CombinedOutput(); err != nil { //nolint:gosec // a test: docker with arguments the test made
			t.Fatalf("sending as %s: %v %s", c.user, err, out)
		}
	}
	for _, c := range combos {
		send(c, "/conf/auth.pw", "via "+c.user)
	}
	deadline := time.Now().Add(20 * time.Second)
	var logs string
	for time.Now().Before(deadline) {
		out, _ := exec.CommandContext(context.Background(), "docker", "logs", name).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
		logs = string(out)
		ok := true
		for _, c := range combos {
			ok = ok && strings.Contains(logs, "via "+c.user)
		}
		if ok {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	for _, c := range combos {
		if !strings.Contains(logs, "via "+c.user) {
			t.Errorf("snmptrapd did not read the notification of %s\n%s", c.user, logs)
		}
	}
	for _, want := range []string{"enterprises.32473.10.0.1", `STRING: "license.grace"`, "Timeticks"} {
		if !strings.Contains(logs, want) {
			t.Errorf("snmptrapd's log lacks %q:\n%s", want, logs)
		}
	}
	// a notification signed with the wrong password is not accepted
	_ = writeFile(t, dir, "wrong.pw", "wrongpassword\n")
	send(combos[2], "/conf/wrong.pw", "via the wrong password")
	time.Sleep(3 * time.Second)
	out, _ := exec.CommandContext(context.Background(), "docker", "logs", name).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
	if strings.Contains(string(out), "via the wrong password") {
		t.Error("a notification signed with the wrong password was accepted")
	}
}

// The module in docs/OSBC-ALARM-MIB.txt is read by net-snmp and names the notifications and objects the channel sends.
func TestTheMIBIsReadByNetSNMP(t *testing.T) {
	docs, err := filepath.Abs("../../docs")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(context.Background(), "docker", "image", "inspect", "osbc-snmptrapd:test").CombinedOutput(); err != nil {
		t.Skipf("no image with net-snmp: %v %s", err, out)
	}
	for name, want := range map[string]string{"osbcAlarmRaised": ".1.3.6.1.4.1.32473.10.0.1", "osbcAlarmCleared": ".1.3.6.1.4.1.32473.10.0.2", "osbcAlarmAcknowledged": ".1.3.6.1.4.1.32473.10.0.3",
		"osbcAlarmRepeated": ".1.3.6.1.4.1.32473.10.0.4", "osbcAlarmId": ".1.3.6.1.4.1.32473.10.1.1", "osbcAlarmSeq": ".1.3.6.1.4.1.32473.10.1.4", "osbcAlarmAckedBy": ".1.3.6.1.4.1.32473.10.1.8"} {
		out, err := exec.CommandContext(context.Background(), "docker", "run", "--rm", "-v", docs+":/docs:ro", "osbc-snmptrapd:test", "snmptranslate", "-M", "+/docs", "-m", "OSBC-ALARM-MIB", "-On", "OSBC-ALARM-MIB::"+name).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("%s: %q %v, want %s", name, out, err, want)
		}
	}
}
