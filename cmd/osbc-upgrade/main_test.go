// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// medium makes a signed medium and a key folder that trusts it.
func medium(t *testing.T, version, minFrom string) (iso, keys string) {
	t.Helper()
	return mediumOf(t, version, minFrom, false)
}

func mediumOf(t *testing.T, version, minFrom string, test bool) (iso, keys string) {
	t.Helper()
	old := upgrade.KeyOwner
	t.Cleanup(func() { upgrade.KeyOwner = old })
	upgrade.KeyOwner = uid()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	iso, keys = t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(iso, "repo"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	body := []byte("package")
	if err := os.WriteFile(filepath.Join(iso, "repo/osbc.rpm"), body, 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	h := sha256.Sum256(body)
	m := upgrade.Manifest{Format: 1, Product: "osbc", Version: version, MinFrom: minFrom, Arch: "x86_64", Released: "2026-12-20", Test: test,
		Files: []upgrade.File{{Path: "repo/osbc.rpm", SHA256: hex.EncodeToString(h[:]), Size: int64(len(body))}}}
	b, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(iso, "manifest.json"), b, 0o644)                         //nolint:gosec // a test tree
	_ = os.WriteFile(filepath.Join(iso, "manifest.json.sig"), upgrade.Sign(priv, b), 0o644) //nolint:gosec // a test tree
	p := filepath.Join(keys, "release.pub")
	_ = os.WriteFile(p, []byte(hex.EncodeToString(pub)+"\n"), 0o644) //nolint:gosec // a test key
	_ = os.Chmod(p, 0o644)                                           //nolint:gosec // a test key
	return iso, keys
}

func runVerify(args []string, current string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, host{version: current, arch: "x86_64"})
	return code, out.String(), errb.String()
}

func TestVerifySaysWhatTheMediumWouldUpgradeTo(t *testing.T) {
	iso, keys := medium(t, "2.1.0", "2.0.0")
	code, out, errs := runVerify([]string{"verify", "-iso", iso, "-keys", keys}, "2.0.1")
	if code != 0 || !strings.Contains(out, "2.0.1 to 2.1.0") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
}

func TestATestMediumIsNamedAndNotForARelease(t *testing.T) {
	iso, keys := mediumOf(t, "2.1.0", "2.0.0", true)
	for _, c := range []struct {
		name  string
		extra []string
		test  bool // the release of the host
		ok    bool
	}{{"a release", nil, false, false}, {"a release, and a person says so", []string{"-test-medium"}, false, true}, {"a test release", nil, true, true}} {
		var o, e bytes.Buffer
		code := run(append([]string{"verify", "-iso", iso, "-keys", keys}, c.extra...), &o, &e, host{version: "2.0.0", arch: "x86_64", test: c.test})
		if (code == 0) != c.ok || !strings.Contains(o.String()+e.String(), upgrade.TestMark) || !c.ok && !strings.Contains(e.String(), "-test-medium") {
			t.Errorf("%s: %d %q %q", c.name, code, o.String(), e.String())
		}
	}
	iso, keys = medium(t, "2.1.0", "2.0.0")
	if _, out, _ := runVerify([]string{"verify", "-iso", iso, "-keys", keys}, "2.0.0"); strings.Contains(out, upgrade.TestMark) {
		t.Errorf("a release is called a test: %q", out)
	}
	// what apply does with it is the choice of the host and of the person
	for _, c := range []struct {
		asked, test, want bool
	}{{false, false, false}, {true, false, true}, {false, true, true}} {
		var got envAsked
		h := fakeHost("2.0.0", 0, &got)
		h.test = c.test
		if h.applyEnv("/s", 0, false, false, c.asked).TakeTest != c.want {
			t.Errorf("%+v", c)
		}
	}
}

func TestVerifyRefusesWhatMayNotBeUsed(t *testing.T) {
	old := upgrade.KeyOwner
	t.Cleanup(func() { upgrade.KeyOwner = old })
	upgrade.KeyOwner = uid()
	iso, keys := medium(t, "2.1.0", "2.0.0")
	for name, c := range map[string]struct {
		args    []string
		current string
	}{
		"a downgrade":     {[]string{"verify", "-iso", iso, "-keys", keys}, "2.2.0"},
		"too old a host":  {[]string{"verify", "-iso", iso, "-keys", keys}, "1.0.0"},
		"a dev build":     {[]string{"verify", "-iso", iso, "-keys", keys}, "dev"},
		"no keys":         {[]string{"verify", "-iso", iso, "-keys", t.TempDir()}, "2.0.0"},
		"no medium":       {[]string{"verify", "-iso", t.TempDir(), "-keys", keys}, "2.0.0"},
		"no iso flag":     {[]string{"verify", "-keys", keys}, "2.0.0"},
		"an unknown verb": {[]string{"install"}, "2.0.0"},
	} {
		if code, out, _ := runVerify(c.args, c.current); code == 0 {
			t.Errorf("%s: taken (%q)", name, out)
		}
	}
}

// uid is the user running the tests, as the trusted owner of the key files they make.
func uid() uint32 { return uint32(os.Getuid()) } //nolint:gosec // a user id fits

// fakeEnv is a host whose lock is refused: Apply and Recover end at once, and the test sees what was asked of the host.
func fakeHost(current string, euid int, got *envAsked) host {
	return host{version: current, arch: "x86_64", euid: euid, newEnv: func(stateDir string, drainWait time.Duration, drop, _ bool) upgrade.Env {
		*got = envAsked{stateDir, drainWait, drop}
		return upgrade.Env{StageRoot: stateDir, Lock: func() (func(), error) { return nil, errors.New("another upgrade is running") }, Audit: func(string, ...string) {}}
	}}
}

type envAsked struct {
	stateDir string
	wait     time.Duration
	drop     bool
}

func TestApplyAndRecoverNeedRootAndTheirFlags(t *testing.T) {
	iso, keys := medium(t, "2.1.0", "2.0.0")
	var got envAsked
	for name, c := range map[string]struct {
		args []string
		euid int
	}{
		"apply as a user":     {[]string{"apply", "-iso", iso, "-keys", keys}, 1000},
		"recover as a user":   {[]string{"recover", "-keys", keys}, 1000},
		"apply without iso":   {[]string{"apply", "-keys", keys}, 0},
		"apply with an arg":   {[]string{"apply", "-iso", iso, "-keys", keys, "extra"}, 0},
		"apply a bad wait":    {[]string{"apply", "-iso", iso, "-keys", keys, "-drain-wait", "-5m"}, 0},
		"apply a huge wait":   {[]string{"apply", "-iso", iso, "-keys", keys, "-drain-wait", "9999h"}, 0},
		"recover with an iso": {[]string{"recover", "-iso", iso}, 0},
	} {
		code, out, errs := func() (int, string, string) {
			var o, e bytes.Buffer
			c := run(c.args, &o, &e, fakeHost("2.0.0", c.euid, &got))
			return c, o.String(), e.String()
		}()
		if code == 0 {
			t.Errorf("%s: taken (%q %q)", name, out, errs)
		}
		if got != (envAsked{}) {
			t.Errorf("%s: the host was touched: %+v", name, got)
		}
	}
}

func TestApplyPassesWhatTheOperatorAskedAndFailsWhenTheUpgradeFails(t *testing.T) {
	iso, keys := medium(t, "2.1.0", "2.0.0")
	var got envAsked
	var o, e bytes.Buffer
	code := run([]string{"apply", "-iso", iso, "-keys", keys, "-state-dir", "/some/state", "-drain-wait", "3m", "-drop-calls"}, &o, &e, fakeHost("2.0.0", 0, &got))
	if code != 1 || got != (envAsked{"/some/state", 3 * time.Minute, true}) || !strings.Contains(e.String(), "another upgrade is running") {
		t.Errorf("%d %+v %q", code, got, e.String())
	}
	// no key this host trusts: nothing is asked of the host at all
	got = envAsked{}
	e.Reset()
	if code := run([]string{"apply", "-iso", iso, "-keys", t.TempDir()}, &o, &e, fakeHost("2.0.0", 0, &got)); code == 0 || got != (envAsked{}) {
		t.Errorf("%d %+v", code, got)
	}
	// recover goes through the same environment
	got = envAsked{}
	e.Reset()
	if code := run([]string{"recover", "-keys", keys, "-state-dir", "/some/state"}, &o, &e, fakeHost("2.0.0", 0, &got)); code != 1 || got.stateDir != "/some/state" {
		t.Errorf("%d %+v %q", code, got, e.String())
	}
}

func shipped(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "sbc", name)) //nolint:gosec // a file of this repository
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// What the image needs so that an upgrade that did not end is recovered at boot, without ever reaching the network, and no more.
func TestTheImageShipsTheToolAndTheRecoveryUnit(t *testing.T) {
	unit := shipped(t, "osbc-upgrade-recover.service")
	for _, want := range []string{
		"ConditionPathExists=|/var/lib/osbc-upgrade/upgrade.journal\n", "ConditionPathExists=|/var/lib/osbc-upgrading\n", "ExecStart=/usr/sbin/osbc-upgrade recover\n", "Type=oneshot\n", "IPAddressDeny=any\n",
		"UMask=0077\n", "WantedBy=multi-user.target\n", "After=local-fs.target kamailio.service rtpengine.service osbc-ha.service\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("the unit lacks %q", want)
		}
	}
	for _, not := range []string{"\nNoNewPrivileges=yes", "\nRestrictAddressFamilies=", "Before=kamailio"} {
		if strings.Contains(unit, not) {
			t.Errorf("the unit has %q: it would stop the package manager, or deadlock the restart", not)
		}
	}
	tmp := shipped(t, "osbc-tmpfiles.conf")
	for _, want := range []string{"\nd /var/lib/osbc-upgrade 0700 root root -\n", "\nd /etc/osbc/upgrade-keys 0755 root root -\n"} {
		if !strings.Contains(tmp, want) {
			t.Errorf("tmpfiles lacks %q", want)
		}
	}
	c, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"./cmd/osbc-upgrade", "/out/osbc-upgrade", "/usr/sbin/osbc-upgrade", "packaging/sbc/osbc-upgrade-recover.service",
		"/usr/lib/systemd/system/osbc-upgrade-recover.service", "systemctl enable osbc-upgrade-recover.service"} {
		if !strings.Contains(c, want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
	// the release tool never goes onto an SBC: it holds no key, but it is for the release environment
	if strings.Contains(c, "osbc-upgrade-sign") {
		t.Error("the release tool is in the image")
	}
}
