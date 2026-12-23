// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
)

func me(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func TestUsage(t *testing.T) {
	var o, e bytes.Buffer
	if c := run(nil, &o, &e, 0); c != 2 {
		t.Errorf("%d", c)
	}
	if c := run([]string{"run"}, &o, &e, 0); c != 2 {
		t.Errorf("%d", c)
	}
}

func TestRootOnly(t *testing.T) {
	var o, e bytes.Buffer
	if c := run([]string{"run", "-spool", t.TempDir(), "-owner", me(t)}, &o, &e, 1000); c != 1 || !strings.Contains(e.String(), "root") {
		t.Errorf("%d %s", c, e.String())
	}
}

func TestNothingWaiting(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var o, e bytes.Buffer
	c := run([]string{"run", "-spool", dir, "-owner", me(t)}, &o, &e, 0)
	if os.Geteuid() == 0 {
		if c != 1 || !strings.Contains(e.String(), "must not be root") {
			t.Errorf("a root service user: %d %s", c, e.String())
		}
		return
	}
	if c != 0 {
		t.Errorf("%d %s", c, e.String())
	}
}

func TestReadSystemUUID(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if g, err := readSystemUUID(write("ok", "4C4C4544-0042-3510-8052-B9C04F4D3033\n")); err != nil || g != "4c4c4544-0042-3510-8052-b9c04f4d3033" {
		t.Errorf("%q %v", g, err)
	}
	for name, body := range map[string]string{"zero": "00000000-0000-0000-0000-000000000000\n", "junk": "To Be Filled By O.E.M.\n", "empty": "", "big": strings.Repeat("a", 100000)} {
		if g, err := readSystemUUID(write(name, body)); err == nil {
			t.Errorf("%s accepted as %q", name, g)
		}
	}
	if _, err := readSystemUUID(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "system UUID") {
		t.Errorf("%v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "ok"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := readSystemUUID(filepath.Join(dir, "link")); err == nil {
		t.Error("a link is not followed")
	}
}

func TestCaptureFlagIsKnown(t *testing.T) {
	var o, e bytes.Buffer
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if c := run([]string{"run", "-spool", dir, "-owner", me(t), "-capture", t.TempDir()}, &o, &e, 1000); c != 1 || strings.Contains(e.String(), "usage") {
		t.Errorf("%d %s", c, e.String())
	}
}

func TestNoLocalBMCPointsToTheNetworkRead(t *testing.T) {
	m := filesweb.ErrNoLocalBMC.Error()
	if !strings.Contains(m, "Read the GUID from the BMC address") || !strings.Contains(m, "redfish") {
		t.Error(m)
	}
}

// fakeTool is a program that writes its arguments and the IPMI_PASSWORD of its environment into a file, and prints a GUID (or fails).
func fakeTool(t *testing.T, fail bool) (prog, log string) {
	t.Helper()
	d := t.TempDir()
	prog, log = filepath.Join(d, "ipmitool"), filepath.Join(d, "log")
	body := "#!/bin/sh\necho \"$@\" > '" + log + "'\necho \"pw=$IPMI_PASSWORD\" >> '" + log + "'\necho \"path=$PATH home=$HOME x=$SECRET_X\" >> '" + log + "'\n"
	if fail {
		body += "echo 'Error: bad' >&2\nexit 1\n"
	} else {
		body += "echo 'System GUID  : 6d1c2b9a-3f4e-4a5b-8c7d-0123456789ab'\n"
	}
	if err := os.WriteFile(prog, []byte(body), 0o700); err != nil { //nolint:gosec // a test script
		t.Fatal(err)
	}
	return prog, log
}

func TestNetworkGUIDRunnerGivesThePasswordOnlyInTheEnvironment(t *testing.T) {
	t.Setenv("SECRET_X", "leak")
	prog, log := fakeTool(t, false)
	out, err := runIPMINet(prog, []string{"ipmitool", "-E", "mc", "guid"}, "s3cret", nil)
	if err != nil || !strings.Contains(out, "6d1c2b9a") {
		t.Fatalf("%q %v", out, err)
	}
	b, _ := os.ReadFile(log) //nolint:gosec // the test's own file
	got := string(b)
	if !strings.Contains(got, "-E mc guid\n") || strings.Contains(strings.SplitN(got, "\n", 2)[0], "s3cret") {
		t.Errorf("arguments: %s", got)
	}
	if !strings.Contains(got, "pw=s3cret") {
		t.Errorf("the password is not in the environment: %s", got)
	}
	if strings.Contains(got, "leak") || strings.Contains(got, "home=/") {
		t.Errorf("the environment of the child is not clean: %s", got)
	}
}

func TestNetworkGUIDRunnerFailureHasNoPassword(t *testing.T) {
	prog, _ := fakeTool(t, true)
	_, err := runIPMINet(prog, []string{"ipmitool", "mc", "guid"}, "s3cret", nil)
	if err == nil || strings.Contains(err.Error(), "s3cret") || !strings.Contains(err.Error(), "Error: bad") {
		t.Errorf("%v", err)
	}
}

func TestNetworkGUIDRunnerCapsItsOutput(t *testing.T) {
	d := t.TempDir()
	prog := filepath.Join(d, "ipmitool")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\nhead -c 300000 /dev/zero | tr '\\0' x\n"), 0o700); err != nil { //nolint:gosec // a test script
		t.Fatal(err)
	}
	out, err := runIPMINet(prog, []string{"ipmitool"}, "pw", nil)
	if err != nil || len(out) > 64*1024 {
		t.Errorf("%d %v", len(out), err)
	}
}

func TestNetworkHelperTakesOnlyTheNetworkRead(t *testing.T) {
	d := dirs{tls: "/t", ha: "/h", channels: "/c", sso: "/s", capture: "/p", snmp: "/n"}
	n := helperEnv(1000, true, d, nil)
	if len(n.Ops) != 1 || !n.Ops[filesweb.OpGUIDNet] || n.GUIDNet == nil || len(n.Areas) != 1 || n.Areas[filesweb.AreaHA] != "/h" {
		t.Errorf("%+v", n)
	}
	if n.GUID != nil || n.SystemUUID != nil || n.Restart != nil {
		t.Error("the network helper can do more than read a BMC")
	}
	m := helperEnv(1000, false, d, nil)
	if m.Ops != nil || m.GUIDNet != nil || len(m.Areas) != 6 || m.Areas[filesweb.AreaSNMP] != "/n" || m.GUID == nil || m.SystemUUID == nil || m.Restart == nil {
		t.Errorf("%+v", m)
	}
}

func TestNetFlagIsKnown(t *testing.T) {
	var o, e bytes.Buffer
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if c := run([]string{"run", "-spool", dir, "-owner", me(t), "-net"}, &o, &e, 1000); c != 1 || strings.Contains(e.String(), "usage") {
		t.Errorf("%d %s", c, e.String())
	}
}
