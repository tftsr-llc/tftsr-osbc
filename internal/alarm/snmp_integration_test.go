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
	// the users of INFORMs: the receiver is the authoritative engine, so they are made without an engine ID (localized to the receiver's own)
	for _, c := range combos {
		priv := ""
		if c.priv {
			priv = " AES privpassword"
		}
		fmt.Fprintf(&conf, "createUser i-%s %s authpassword%s\nauthUser log i-%s\n", c.user, c.snmpAuth, priv, c.user)
	}
	_ = writeFile(t, dir, "snmptrapd.conf", conf.String())
	name := fmt.Sprintf("osbc-snmptrapd-%d", time.Now().UnixNano())
	run := exec.CommandContext(context.Background(), "docker", "run", "-d", "--rm", "--name", name, "-v", dir+":/conf:ro", //nolint:gosec // a test: docker with arguments the test made
		"osbc-snmptrapd:test", "sh", "-c", "while true; do snmptrapd -f -Lo -n -p /tmp/trapd.pid -c /conf/snmptrapd.conf udp:162; sleep 1; done")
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
	sendCmd := func(c combo, authFile, detail string, inform bool) ([]byte, error) {
		t.Helper()
		args := []string{"run", "--rm", "--network", "container:" + name, "-v", dir + ":/conf", "osbc-snmptrapd:test", "/conf/snmpsend", "-addr", "127.0.0.1:162", "-user", c.user, "-auth", c.auth,
			"-auth-file", authFile, "-state", "/tmp/state.json", "-detail", detail}
		if inform {
			args = append(args, "-inform")
		} else {
			args = append(args, "-engine", engine)
		}
		if c.priv {
			args = append(args, "-priv-file", "/conf/priv.pw")
		}
		return exec.CommandContext(context.Background(), "docker", args...).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
	}
	send := func(c combo, authFile, detail string) {
		t.Helper()
		if out, err := sendCmd(c, authFile, detail, false); err != nil {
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
	// INFORMs: the sender exits successfully only when snmptrapd has confirmed, so each is both confirmed and logged
	for _, c := range combos {
		ic := c
		ic.user = "i-" + c.user
		if out, err := sendCmd(ic, "/conf/auth.pw", "inform via "+c.user, true); err != nil {
			t.Errorf("the inform of %s was not confirmed: %v %s", c.user, err, out)
		}
	}
	// the receiver restarts between two INFORMs of one sender with encryption: the second is still confirmed (the sender learns the receiver again;
	// the report of a new boot is not encrypted, whatever the INFORM was)
	rc := combos[2]
	rc.user = "i-" + rc.user
	restart := exec.CommandContext(context.Background(), "docker", "run", "--rm", "--network", "container:"+name, "-v", dir+":/conf", "osbc-snmptrapd:test", "/conf/snmpsend", "-addr", "127.0.0.1:162", //nolint:gosec // a test: docker with arguments the test made
		"-user", rc.user, "-auth", rc.auth, "-auth-file", "/conf/auth.pw", "-priv-file", "/conf/priv.pw", "-inform", "-count", "2", "-interval", "12s", "-detail", "across a restart")
	var restartOut bytes.Buffer
	restart.Stdout, restart.Stderr = &restartOut, &restartOut
	if err := restart.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second)
	if out, err := exec.CommandContext(context.Background(), "docker", "exec", name, "sh", "-c", "kill -TERM $(cat /tmp/trapd.pid)").CombinedOutput(); err != nil { //nolint:gosec // a test: docker with arguments the test made
		t.Fatalf("stopping snmptrapd (the container starts it again): %v %s", err, out)
	}
	if err := restart.Wait(); err != nil {
		t.Errorf("the second inform across a restart was not confirmed: %v %s", err, restartOut.String())
	}
	// a heartbeat is a notification of its own (no alarm behind it), sent as an INFORM too
	hc := combos[2]
	hc.user = "i-" + hc.user
	hargs := []string{"run", "--rm", "--network", "container:" + name, "-v", dir + ":/conf", "osbc-snmptrapd:test", "/conf/snmpsend", "-addr", "127.0.0.1:162", "-user", hc.user, "-auth", hc.auth,
		"-auth-file", "/conf/auth.pw", "-priv-file", "/conf/priv.pw", "-inform", "-kind", "heartbeat", "-detail", "every 300 seconds"}
	if out, err := exec.CommandContext(context.Background(), "docker", hargs...).CombinedOutput(); err != nil { //nolint:gosec // a test: docker with arguments the test made
		t.Errorf("the heartbeat was not confirmed: %v %s", err, out)
	}
	// an INFORM with the wrong password is not confirmed (and says why)
	_ = writeFile(t, dir, "wrong.pw", "wrongpassword\n")
	wc := combos[2]
	wc.user = "i-" + wc.user
	if out, err := sendCmd(wc, "/conf/wrong.pw", "inform with the wrong password", true); err == nil {
		t.Errorf("an inform with the wrong password was confirmed: %s", out)
	} else if !strings.Contains(string(out), "usmStatsWrongDigests") {
		t.Errorf("the failure does not say why: %s", out)
	}
	time.Sleep(2 * time.Second)
	il, _ := exec.CommandContext(context.Background(), "docker", "logs", name).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
	if !strings.Contains(string(il), "enterprises.32473.10.0.5") || !strings.Contains(string(il), "every 300 seconds") {
		t.Error("snmptrapd did not log the heartbeat")
	}
	for _, c := range combos {
		if !strings.Contains(string(il), "inform via "+c.user) {
			t.Errorf("snmptrapd did not log the inform of %s", c.user)
		}
	}
	for _, want := range []string{"across a restart #1", "across a restart #2"} {
		if !strings.Contains(string(il), want) {
			t.Errorf("snmptrapd did not log %q", want)
		}
	}
	if strings.Contains(string(il), "inform with the wrong password") {
		t.Error("an inform with the wrong password was logged")
	}
	// a notification signed with the wrong password is not accepted
	send(combos[2], "/conf/wrong.pw", "via the wrong password")
	time.Sleep(3 * time.Second)
	out, _ := exec.CommandContext(context.Background(), "docker", "logs", name).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
	if strings.Contains(string(out), "via the wrong password") {
		t.Error("a notification signed with the wrong password was accepted")
	}
}

// The module in docs/OSBC-ALARM-MIB.txt is read by net-snmp and names the notifications and objects the channel sends.
func TestTheMIBIsReadByNetSNMP(t *testing.T) {
	docs, err := filepath.Abs("../../docs") // the copies there are the modules (internal/mib)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(context.Background(), "docker", "image", "inspect", "osbc-snmptrapd:test").CombinedOutput(); err != nil {
		t.Skipf("no image with net-snmp: %v %s", err, out)
	}
	for name, want := range map[string]string{"osbcAlarmRaised": "." + DefaultEnterprise + ".10.0.1", "osbcAlarmCleared": "." + DefaultEnterprise + ".10.0.2", "osbcAlarmAcknowledged": "." + DefaultEnterprise + ".10.0.3",
		"osbcAlarmRepeated": "." + DefaultEnterprise + ".10.0.4", "osbcAlarmHeartbeat": "." + DefaultEnterprise + ".10.0.5", "osbcAlarmId": "." + DefaultEnterprise + ".10.1.1", "osbcAlarmSeq": "." + DefaultEnterprise + ".10.1.4", "osbcAlarmAckedBy": "." + DefaultEnterprise + ".10.1.8"} {
		out, err := exec.CommandContext(context.Background(), "docker", "run", "--rm", "-v", docs+":/docs:ro", "osbc-snmptrapd:test", "snmptranslate", "-M", "+/docs", "-m", "OSBC-ALARM-MIB", "-On", "OSBC-ALARM-MIB::"+name).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("%s: %q %v, want %s", name, out, err, want)
		}
	}
}
