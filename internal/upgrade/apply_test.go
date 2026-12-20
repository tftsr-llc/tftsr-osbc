// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// host is a fake host: every command it is asked to run, in order, and what each step does.
type host struct {
	t        *testing.T
	log      []string
	stage    string
	iso      *rig
	prev     *rig
	free     uint64
	mounts   string
	fail     map[string]error // a step (the first words of a command, or the name of a hook) that fails
	healthy  []bool           // the answers of the health check, in order
	audits   []string
	resumed  int
	saved    int
	restored int
	locked   int
}

func (h *host) note(s string) { h.log = append(h.log, s) }

func newHost(t *testing.T) *host {
	t.Helper()
	old := KeyOwner
	t.Cleanup(func() { KeyOwner = old })
	KeyOwner = uint32(os.Getuid()) //nolint:gosec // a user id fits
	h := &host{t: t, stage: filepath.Join(t.TempDir(), "state"), fail: map[string]error{}, free: 1 << 40, healthy: []bool{true}}
	if err := os.Mkdir(h.stage, 0o700); err != nil {
		t.Fatal(err)
	}
	h.iso = newRig(t)
	h.mounts = "36 1 7:0 / " + h.iso.root + " ro,nodev,nosuid,noexec,relatime - iso9660 /dev/loop0 ro\n"
	// the packages of the version that runs now are kept in `previous`, signed by the same key
	h.prev = &rig{root: filepath.Join(h.stage, "previous"), pub: h.iso.pub, priv: h.iso.priv}
	h.prev.m = Manifest{Format: 1, Product: "osbc", Version: "2.0.0", MinFrom: "1.0.0", Arch: "x86_64", Released: "2026-06-01", Files: nil}
	body := "old package"
	if err := os.MkdirAll(filepath.Join(h.prev.root, "repo"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.prev.root, "repo/osbc-2.0.0.x86_64.rpm"), []byte(body), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	h.prev.m.Files = []File{{Path: "repo/osbc-2.0.0.x86_64.rpm", SHA256: sum([]byte(body)), Size: int64(len(body))}}
	h.prev.write(t)
	return h
}

func (h *host) env() Env {
	return Env{
		StageRoot: h.stage,
		Run: func(name string, args ...string) ([]byte, error) {
			c := name + " " + strings.Join(args, " ")
			h.note(c)
			for k, err := range h.fail {
				if strings.HasPrefix(c, k) {
					return nil, err
				}
			}
			if name == "rpm" {
				return []byte("osbc 2.0.0-1\nkamailio 6.1.4-1\nrtpengine 26.3.1.4-1\n"), nil
			}
			return nil, nil
		},
		Mountinfo: func() ([]byte, error) { return []byte(h.mounts), nil },
		Resolve:   func(p string) (string, error) { return p, nil },
		Free:      func(string) (uint64, error) { return h.free, nil },
		Lock:      func() (func(), error) { h.locked++; return func() { h.locked-- }, nil },
		Quiesce:   func() error { h.note("quiesce"); return h.fail["quiesce"] },
		Drain:     func() error { h.note("drain"); return h.fail["drain"] },
		Resume:    func() error { h.note("resume"); h.resumed++; return h.fail["resume"] },
		SaveConfig: func() (func() error, error) {
			h.note("save-config")
			h.saved++
			if err := h.fail["save-config"]; err != nil {
				return nil, err
			}
			return func() error { h.note("restore-config"); h.restored++; return h.fail["restore-config"] }, nil
		},
		Check:   func() error { h.note("check"); return h.fail["check"] },
		Restart: func() error { h.note("restart"); return h.fail["restart"] },
		Health: func() error {
			h.note("health")
			ok := true
			if len(h.healthy) > 0 {
				ok, h.healthy = h.healthy[0], h.healthy[1:]
			}
			if !ok {
				return errors.New("the self-test call failed")
			}
			return nil
		},
		Audit: func(event string, kv ...string) { h.audits = append(h.audits, event+" "+strings.Join(kv, " ")) },
		Now:   func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) },
	}
}

func (h *host) apply() error {
	return Apply(h.iso.root, []ed25519.PublicKey{h.iso.pub}, "2.0.0", "x86_64", h.env())
}

func (h *host) idx(prefix string) int {
	for i, c := range h.log {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func TestAnUpgradeGoesInOrderAndKeepsThePreviousRelease(t *testing.T) {
	h := newHost(t)
	if err := h.apply(); err != nil {
		t.Fatalf("%v\n%v", err, h.log)
	}
	order := []string{"rpm -q", "save-config", "quiesce", "drain", "dnf", "check", "restart", "health", "resume"}
	last := -1
	for _, p := range order {
		i := h.idx(p)
		if i < 0 || i < last {
			t.Fatalf("%q is not in its place (%d after %d): %v", p, i, last, h.log)
		}
		last = i
	}
	// what dnf is given: only the staged copy, no other repository, no network, never the medium
	dnf := h.log[h.idx("dnf")]
	for _, want := range []string{"dnf upgrade -y", "--disablerepo=*", "--repofrompath=osbc-upgrade,", "--enablerepo=osbc-upgrade", "osbc", "kamailio", "rtpengine"} {
		if !strings.Contains(dnf, want) {
			t.Errorf("dnf lacks %q: %s", want, dnf)
		}
	}
	for _, c := range h.log {
		if strings.Contains(c, h.iso.root) {
			t.Errorf("the medium itself was given to a command: %s", c)
		}
		if strings.Contains(c, "sh -c") || strings.Contains(c, ";") {
			t.Errorf("a shell: %s", c)
		}
	}
	// the new release is now the previous one, the old previous is gone, the staging of this run is gone
	m, err := Open(filepath.Join(h.stage, "previous"), []ed25519.PublicKey{h.iso.pub})
	if err != nil || m.Version != "2.1.0" {
		t.Errorf("previous is %+v %v", m, err)
	}
	ents, _ := os.ReadDir(h.stage)
	for _, e := range ents {
		if e.Name() != "previous" {
			t.Errorf("%s was left in the state folder", e.Name())
		}
	}
	if h.locked != 0 {
		t.Error("the lock was kept")
	}
	if len(h.audits) < 3 || !strings.Contains(strings.Join(h.audits, "\n"), "2.1.0") {
		t.Errorf("audit: %v", h.audits)
	}
}

func TestAMediumThatIsNotMountedSafelyIsRefusedAndNothingChanges(t *testing.T) {
	for name, mounts := range map[string]string{
		"writable":                  "36 1 7:0 / ISO rw,nodev,nosuid,noexec - iso9660 /dev/loop0 rw\n",
		"no nodev":                  "36 1 7:0 / ISO ro,nosuid,noexec - iso9660 /dev/loop0 ro\n",
		"no nosuid":                 "36 1 7:0 / ISO ro,nodev,noexec - iso9660 /dev/loop0 ro\n",
		"no noexec":                 "36 1 7:0 / ISO ro,nodev,nosuid - iso9660 /dev/loop0 ro\n",
		"not a mount":               "36 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
		"a folder of another mount": "36 1 8:1 / /mnt rw,nodev,nosuid,noexec - ext4 /dev/sda1 rw\n",
		"nothing":                   "",
	} {
		h := newHost(t)
		h.mounts = strings.ReplaceAll(mounts, "ISO", h.iso.root)
		if err := h.apply(); err == nil {
			t.Errorf("%s: taken", name)
		}
		if len(h.log) != 0 {
			t.Errorf("%s: something ran: %v", name, h.log)
		}
	}
	// a mount point written with escapes (a space) is read
	h := newHost(t)
	h.mounts = "36 1 7:0 / " + strings.ReplaceAll(h.iso.root, " ", `\040`) + " ro,nodev,nosuid,noexec - iso9660 /dev/loop0 ro\n"
	if err := h.apply(); err != nil {
		t.Errorf("a good mount: %v", err)
	}
}

func TestAnUpgradeThatCannotBeRolledBackOrDoesNotFitIsRefusedFirst(t *testing.T) {
	h := newHost(t)
	h.free = 10
	if err := h.apply(); err == nil || len(h.log) != 0 {
		t.Errorf("a full disk was taken: %v %v", err, h.log)
	}
	h = newHost(t)
	if err := os.RemoveAll(filepath.Join(h.stage, "previous")); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(); err == nil || h.idx("quiesce") >= 0 || h.idx("dnf") >= 0 {
		t.Errorf("an upgrade without the packages to go back to was taken: %v %v", err, h.log)
	}
	// a previous release that was changed on the disk is not a way back
	h = newHost(t)
	if err := os.WriteFile(filepath.Join(h.stage, "previous/repo/osbc-2.0.0.x86_64.rpm"), []byte("tampered"), 0o644); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := h.apply(); err == nil || h.idx("dnf") >= 0 {
		t.Errorf("a tampered previous release was taken: %v", err)
	}
	// a state folder others can write to
	h = newHost(t)
	if err := os.Chmod(h.stage, 0o777); err != nil { //nolint:gosec // the test makes it writable
		t.Fatal(err)
	}
	if err := h.apply(); err == nil || len(h.log) != 0 {
		t.Errorf("a writable state folder was taken: %v", err)
	}
}

func TestAnActiveNodeThatCannotBeQuiescedIsNotUpgraded(t *testing.T) {
	h := newHost(t)
	h.fail["quiesce"] = errors.New("the active node of a pair is not quiesced")
	if err := h.apply(); err == nil || h.idx("dnf") >= 0 || h.idx("restart") >= 0 {
		t.Errorf("%v %v", err, h.log)
	}
	if h.resumed != 0 {
		t.Error("something was resumed that was never quiesced")
	}
}

func TestAFailedHealthCheckRollsBackAndTheNodeIsResumedOnlyWhenHealthy(t *testing.T) {
	h := newHost(t)
	h.healthy = []bool{false, true} // the new release fails, the old one is fine
	err := h.apply()
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("%v", err)
	}
	down := h.idx("dnf upgrade")
	var sawDowngrade bool
	for _, c := range h.log {
		if strings.HasPrefix(c, "dnf") && strings.Contains(c, "downgrade") {
			sawDowngrade = true
			if !strings.Contains(c, filepath.Join(h.stage, "previous")) && !strings.Contains(c, "previous") {
				t.Errorf("the downgrade is not from the kept release: %s", c)
			}
		}
	}
	if down < 0 || !sawDowngrade || h.restored != 1 || h.resumed != 1 {
		t.Errorf("down %d downgrade %v restored %d resumed %d: %v", down, sawDowngrade, h.restored, h.resumed, h.log)
	}
	// previous is still the old release
	if m, err := Open(filepath.Join(h.stage, "previous"), []ed25519.PublicKey{h.iso.pub}); err != nil || m.Version != "2.0.0" {
		t.Errorf("previous: %+v %v", m, err)
	}
}

func TestAPackageTransactionThatFailsOrABadConfigurationRollsBackBeforeAnyRestart(t *testing.T) {
	for _, step := range []string{"dnf upgrade", "check"} {
		h := newHost(t)
		h.fail[step] = errors.New("it failed")
		err := h.apply()
		if err == nil || !strings.Contains(err.Error(), "rolled back") {
			t.Errorf("%s: %v", step, err)
		}
		// the first restart is the one after the rollback, and only then
		first := h.idx("restart")
		down := -1
		for i, c := range h.log {
			if strings.HasPrefix(c, "dnf") && strings.Contains(c, "downgrade") {
				down = i
			}
		}
		if down < 0 || (first >= 0 && first < down) {
			t.Errorf("%s: the new release was restarted before the way back: %v", step, h.log)
		}
	}
}

func TestARollbackThatFailsLeavesTheNodeQuiescedAndSaysSo(t *testing.T) {
	h := newHost(t)
	h.healthy = []bool{false, false}
	err := h.apply()
	if err == nil || !strings.Contains(err.Error(), "NOT rolled back") && !strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("%v", err)
	}
	if h.resumed != 0 {
		t.Error("a node that is not healthy was resumed")
	}
	// the downgrade itself fails
	h2 := newHost(t)
	h2.healthy = []bool{false}
	env := h2.env()
	run := env.Run
	env.Run = func(name string, args ...string) ([]byte, error) {
		if name == "dnf" && len(args) > 1 && strings.Contains(strings.Join(args, " "), "downgrade") {
			h2.note("dnf downgrade FAILS")
			return nil, errors.New("no way back")
		}
		return run(name, args...)
	}
	err = Apply(h2.iso.root, []ed25519.PublicKey{h2.iso.pub}, "2.0.0", "x86_64", env)
	if err == nil || h2.resumed != 0 || !strings.Contains(strings.Join(h2.audits, "\n"), "rollback-failed") {
		t.Errorf("%v resumed %d audits %v", err, h2.resumed, h2.audits)
	}
}

func TestOnlyOneUpgradeRunsAtATime(t *testing.T) {
	h := newHost(t)
	env := h.env()
	env.Lock = func() (func(), error) { return nil, errors.New("another upgrade is running") }
	if err := Apply(h.iso.root, []ed25519.PublicKey{h.iso.pub}, "2.0.0", "x86_64", env); err == nil || len(h.log) != 0 {
		t.Errorf("%v %v", err, h.log)
	}
}

func TestADowngradeOrADevelopmentHostIsRefusedBeforeAnythingRuns(t *testing.T) {
	h := newHost(t)
	for _, cur := range []string{"2.1.0", "2.2.0", "dev", "1.0.0"} {
		if err := Apply(h.iso.root, []ed25519.PublicKey{h.iso.pub}, cur, "x86_64", h.env()); err == nil {
			t.Errorf("%s was upgraded", cur)
		}
	}
	if len(h.log) != 0 {
		t.Errorf("%v", h.log)
	}
}

// Calls that did not end in time change nothing yet: the node goes back to taking calls and nothing was installed or downgraded.
func TestCallsThatDoNotEndInTimeStopTheUpgradeBeforeAnythingIsInstalled(t *testing.T) {
	h := newHost(t)
	h.fail["drain"] = errors.New("calls are still up")
	if err := h.apply(); err == nil {
		t.Fatal("taken")
	}
	if h.idx("dnf") >= 0 || h.resumed != 1 {
		t.Errorf("resumed %d: %v", h.resumed, h.log)
	}
}
