// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The scripts run as root with fixed paths. The tests run a copy in which PATH is a directory of fakes, so that nothing is formatted.
type scriptEnv struct {
	dir, bin, log string
}

func newScriptEnv(t *testing.T) *scriptEnv {
	t.Helper()
	d := t.TempDir()
	e := &scriptEnv{dir: d, bin: filepath.Join(d, "bin"), log: filepath.Join(d, "calls.log")}
	if err := os.MkdirAll(e.bin, 0o750); err != nil {
		t.Fatal(err)
	}
	return e
}

// fake installs a program that logs its name and arguments, then runs body.
func (e *scriptEnv) fake(t *testing.T, name, body string) {
	t.Helper()
	s := "#!/bin/sh\necho \"" + name + " $*\" >> \"" + e.log + "\"\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(e.bin, name), []byte(s), 0o700); err != nil { //nolint:gosec // a test fake
		t.Fatal(err)
	}
}

func (e *scriptEnv) run(t *testing.T, script string, rewrite map[string]string, args ...string) (string, int) {
	t.Helper()
	b, err := os.ReadFile(script) //nolint:gosec // our own script, named by the test
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PATH="+e.bin+":/usr/bin:/bin", 1)
	for from, to := range rewrite {
		s = strings.ReplaceAll(s, from, to)
	}
	cp := filepath.Join(e.dir, filepath.Base(script))
	if err := os.WriteFile(cp, []byte(s), 0o700); err != nil { //nolint:gosec // a test copy
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "sh", append([]string{cp}, args...)...) //nolint:gosec // test-only script copy
	out, err := cmd.CombinedOutput()
	rc := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		rc = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), rc
}

func (e *scriptEnv) calls() string {
	b, _ := os.ReadFile(e.log)
	return string(b)
}

func logdiskFakes(t *testing.T, e *scriptEnv, blkidRC int) map[string]string {
	t.Helper()
	e.fake(t, "id", `echo 0`)
	e.fake(t, "lsblk", `case "$*" in *PKNAME*) echo sda;; *TYPE*) echo disk;; *MOUNTPOINT*) ;; *NAME*) echo sdb;; esac`)
	e.fake(t, "findmnt", `case "$*" in *SOURCE*) echo /dev/sda2;; esac`)
	e.fake(t, "blkid", `case "$*" in *"-s UUID"*) echo 1234-abcd; exit 0;; esac; exit `+itoa(blkidRC))
	e.fake(t, "readlink", `echo "$2"`)
	for _, n := range []string{"mkfs.xfs", "umount", "chown", "chmod", "cp", "systemctl", "journalctl"} {
		e.fake(t, n, ``)
	}
	// a bind mount of the root shows the journal directory of the root disk (a link to it in the test)
	e.fake(t, "mount", `if [ "$1" = --bind ]; then mkdir -p "$(dirname "$3`+filepath.Join(e.dir, "journal")+`")"; ln -s "`+filepath.Join(e.dir, "journal")+`" "$3`+filepath.Join(e.dir, "journal")+`"; fi`)
	e.fake(t, "du", `echo "1000	$3"`)
	e.fake(t, "blockdev", `echo 5368709120`)
	for _, d := range []string{"mnt", "journal/old"} {
		if err := os.MkdirAll(filepath.Join(e.dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(e.dir, "journal/old/fss"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "fstab"), []byte("LABEL=osbc-root / xfs defaults 0 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"/var/log/journal": filepath.Join(e.dir, "journal"), "/etc/fstab": filepath.Join(e.dir, "fstab")}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestALogDriveIsFormattedOnlyWhenItIsBlank(t *testing.T) {
	e := newScriptEnv(t)
	rw := logdiskFakes(t, e, 2) // blkid: nothing found
	out, rc := e.run(t, "osbc-logdisk", rw, "/dev/sdb")
	if rc != 0 {
		t.Fatalf("rc %d: %s", rc, out)
	}
	calls := e.calls()
	for _, want := range []string{"mkfs.xfs -q /dev/sdb", "chown root:systemd-journal", "chmod 2755", "journalctl --relinquish-var", "cp -a", "mount --bind / ", "journalctl --flush", "systemctl start osbc-journal-sizing.service"} {
		if !strings.Contains(calls, want) {
			t.Errorf("did not run %q:\n%s", want, calls)
		}
	}
	// the entry names the file system by its UUID, not by a label anybody can put on a disk, and mounts it without privileges
	b, _ := os.ReadFile(filepath.Join(e.dir, "fstab")) //nolint:gosec // a test file
	if !strings.Contains(string(b), "UUID=1234-abcd  "+filepath.Join(e.dir, "journal")+"  xfs  defaults,nofail,x-systemd.device-timeout=10s,nosuid,nodev,noexec,context=system_u:object_r:var_log_t:s0") {
		t.Errorf("fstab:\n%s", b)
	}
	// the old files, with the sealing state, are gone from the root disk
	if _, err := os.Stat(filepath.Join(e.dir, "journal/old/fss")); err == nil {
		t.Error("the old sealing state stayed on the root disk")
	}
	// the copy is made before the drive is mounted over the journal, and the old files are removed only after it is (a run that stops
	// before then loses nothing)
	if strings.Index(calls, "cp -a") > strings.Index(calls, "mount "+filepath.Join(e.dir, "journal")) {
		t.Error("the journal was copied after the drive was mounted over it")
	}
}

func TestALogDriveThatStopsHalfWayGivesTheJournalBackToTheDisk(t *testing.T) {
	e := newScriptEnv(t)
	rw := logdiskFakes(t, e, 2)
	e.fake(t, "cp", `exit 1`)
	if out, rc := e.run(t, "osbc-logdisk", rw, "/dev/sdb"); rc == 0 {
		t.Fatalf("said it worked: %s", out)
	}
	calls := e.calls()
	if strings.LastIndex(calls, "journalctl --flush") < strings.Index(calls, "journalctl --relinquish-var") || !strings.Contains(calls, "journalctl --flush") {
		t.Errorf("the journal was left in memory:\n%s", calls)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "journal/old/fss")); err != nil {
		t.Error("the old files were removed although the copy failed")
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "fstab")); strings.Contains(string(b), "UUID=") { //nolint:gosec // a test file
		t.Error("an fstab entry was made for a drive that has no journal on it")
	}
}

func TestADriveTooSmallForTheJournalIsNotFormatted(t *testing.T) {
	e := newScriptEnv(t)
	rw := logdiskFakes(t, e, 2)
	e.fake(t, "blockdev", `echo 1500`)
	if _, rc := e.run(t, "osbc-logdisk", rw, "/dev/sdb"); rc == 0 || strings.Contains(e.calls(), "mkfs") {
		t.Error("a drive that cannot hold the journal was formatted")
	}
}

func TestADriveWithAnythingOnItIsNotTouched(t *testing.T) {
	for name, rc := range map[string]int{"has a signature": 0, "blkid fails": 4} {
		e := newScriptEnv(t)
		rw := logdiskFakes(t, e, rc)
		out, code := e.run(t, "osbc-logdisk", rw, "/dev/sdb")
		if code == 0 {
			t.Errorf("%s: formatted: %s", name, out)
		}
		for _, bad := range []string{"mkfs", "mount ", "cp "} {
			if strings.Contains(e.calls(), bad) {
				t.Errorf("%s: ran %s:\n%s", name, bad, e.calls())
			}
		}
	}
}

func TestALogDriveIsNotMadeOfAMountedDriveThePartitionedDriveTheRootDiskOrASecondLogDrive(t *testing.T) {
	cases := map[string]func(e *scriptEnv, t *testing.T){
		"a mounted drive": func(e *scriptEnv, t *testing.T) { e.fake(t, "findmnt", `case "$*" in *-S*) echo "/ /dev/sdb1";; esac`) },
		"a drive with partitions": func(e *scriptEnv, t *testing.T) {
			e.fake(t, "lsblk", `case "$*" in *TYPE*) echo disk;; *NAME*) printf 'sdb\nsdb1\n';; esac`)
		},
		"a partition": func(e *scriptEnv, t *testing.T) { e.fake(t, "lsblk", `case "$*" in *TYPE*) echo part;; esac`) },
		"the disk of the root fs": func(e *scriptEnv, t *testing.T) {
			e.fake(t, "lsblk", `case "$*" in *PKNAME*) echo sdb;; *TYPE*) echo disk;; *NAME*) echo sdb;; esac`)
		},
	}
	for name, mod := range cases {
		e := newScriptEnv(t)
		rw := logdiskFakes(t, e, 2)
		mod(e, t)
		if out, rc := e.run(t, "osbc-logdisk", rw, "/dev/sdb"); rc == 0 || strings.Contains(e.calls(), "mkfs") {
			t.Errorf("%s: formatted (rc %d): %s", name, rc, out)
		}
	}
	e := newScriptEnv(t)
	rw := logdiskFakes(t, e, 2)
	if err := os.WriteFile(filepath.Join(e.dir, "fstab"), []byte("UUID=1 "+filepath.Join(e.dir, "journal")+" xfs defaults 0 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, rc := e.run(t, "osbc-logdisk", rw, "/dev/sdb"); rc == 0 || strings.Contains(e.calls(), "mkfs") {
		t.Errorf("a second log drive was made (rc %d): %s", rc, out)
	}
}

func TestOnlyRootMakesALogDrive(t *testing.T) {
	e := newScriptEnv(t)
	rw := logdiskFakes(t, e, 2)
	e.fake(t, "id", `echo 1000`)
	if _, rc := e.run(t, "osbc-logdisk", rw, "/dev/sdb"); rc == 0 || strings.Contains(e.calls(), "mkfs") {
		t.Error("a user made a log drive")
	}
	if _, rc := e.run(t, "osbc-logdisk", rw); rc == 0 {
		t.Error("ran without a device")
	}
}

func TestTheJournalGetsTheSizeOfTheLogDrive(t *testing.T) {
	e := newScriptEnv(t)
	e.fake(t, "mountpoint", ``)
	e.fake(t, "df", `printf 'Size\n1000000000000\n'`)
	e.fake(t, "systemctl", ``)
	conf := filepath.Join(e.dir, "run", "journald.conf.d", "60-osbc-logdisk.conf")
	out, rc := e.run(t, "osbc-journal-sizing", map[string]string{"/run/systemd/journald.conf.d/60-osbc-logdisk.conf": conf})
	if rc != 0 {
		t.Fatalf("rc %d: %s", rc, out)
	}
	b, err := os.ReadFile(conf) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[Journal]\n", "SystemMaxUse=900000000000\n", "SystemKeepFree=50000000000\n", "SystemMaxFileSize=536870912\n", "SystemMaxFiles=1686\n"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("lacks %q:\n%s", want, b)
		}
	}
	if !strings.Contains(e.calls(), "systemctl restart systemd-journald.service") {
		t.Error("journald was not restarted to read it")
	}
	// the age limit is the configured one (logging.retention_days, 30 days by default: the drop-in /etc/systemd/journald.conf.d/61-osbc-retention.conf
	// and the image's default): with a log drive the size caps apply as well, and whichever limit is hit first rotates
	if strings.Contains(string(b), "MaxRetentionSec") {
		t.Errorf("the sizing sets the age limit of the journal, which is the configuration's:\n%s", b)
	}
	s, _ := os.ReadFile("osbc-journal-sizing") //nolint:gosec // our own script
	if strings.Contains(string(s), "MaxRetentionSec=") {
		t.Error("osbc-journal-sizing still writes MaxRetentionSec")
	}
}

// The journal is for root: a fresh log drive has the owner and mode of the journal directory of the image (root:systemd-journal 2755) and no ACL
// is added to it, and the ones that came with the copy are removed, so that a user who is not in the group systemd-journal cannot read it.
func TestALogDriveHoldsNoGroupReadACLs(t *testing.T) {
	e := newScriptEnv(t)
	rw := logdiskFakes(t, e, 2)
	e.fake(t, "setfacl", ``)
	if out, rc := e.run(t, "osbc-logdisk", rw, "/dev/sdb"); rc != 0 {
		t.Fatalf("rc %d: %s", rc, out)
	}
	calls := e.calls()
	for _, want := range []string{"chown root:systemd-journal", "chmod 2755", "setfacl -R -b "} {
		if !strings.Contains(calls, want) {
			t.Errorf("did not run %q:\n%s", want, calls)
		}
	}
	// after the copy (cp -a keeps ACLs), before the drive is unmounted from its temporary place
	if i, j, k := strings.Index(calls, "cp -a"), strings.Index(calls, "setfacl -R -b"), strings.Index(calls, "umount"); i > j || j > k {
		t.Errorf("the ACLs must be removed after the copy and before the unmount:\n%s", calls)
	}
	s, _ := os.ReadFile("osbc-logdisk") //nolint:gosec // our own script
	for _, bad := range []string{"setfacl -m", "setfacl -R -m", "setfacl --modify", "-M ", "d:group", "group:adm", "group:wheel"} {
		if strings.Contains(string(s), bad) {
			t.Errorf("osbc-logdisk gives a group read access to the journal (%q)", bad)
		}
	}
}

func TestALogDriveIsMadeWithoutSetfaclToo(t *testing.T) {
	e := newScriptEnv(t)
	rw := logdiskFakes(t, e, 2)
	// no setfacl in the fake PATH or the host's: the drive has no ACL to remove, and the run goes on
	if _, err := exec.LookPath("setfacl"); err == nil {
		t.Skip("the host has setfacl")
	}
	if out, rc := e.run(t, "osbc-logdisk", rw, "/dev/sdb"); rc != 0 {
		t.Fatalf("rc %d: %s", rc, out)
	}
}

func TestNoSizingWithoutALogDrive(t *testing.T) {
	e := newScriptEnv(t)
	e.fake(t, "mountpoint", `exit 1`)
	e.fake(t, "systemctl", ``)
	conf := filepath.Join(e.dir, "60.conf")
	if _, rc := e.run(t, "osbc-journal-sizing", map[string]string{"/run/systemd/journald.conf.d/60-osbc-logdisk.conf": conf}); rc != 0 {
		t.Fatal("failed without a log drive")
	}
	if _, err := os.Stat(conf); err == nil || strings.Contains(e.calls(), "systemctl") {
		t.Error("a machine without a log drive was resized")
	}
}

func TestTheSealingKeyIsMadeOnceAndKeptForTheOperator(t *testing.T) {
	e := newScriptEnv(t)
	mid := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(filepath.Join(e.dir, "machine-id"), []byte(mid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jdir := filepath.Join(e.dir, "journal", mid)
	if err := os.MkdirAll(jdir, 0o750); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(e.dir, "journal-verification-key")
	e.fake(t, "journalctl", `echo "a1b2c3-d4e5f6/18c5b0-35a4e900"`)
	e.fake(t, "systemctl", ``)
	rw := map[string]string{"/etc/machine-id": filepath.Join(e.dir, "machine-id"), "/var/log/journal": filepath.Join(e.dir, "journal"), "/root/journal-verification-key": key}
	if out, rc := e.run(t, "osbc-journal-seal", rw); rc != 0 {
		t.Fatalf("rc %d: %s", rc, out)
	}
	fi, err := os.Stat(key)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if !strings.Contains(e.calls(), "journalctl --setup-keys --interval=15min") || !strings.Contains(e.calls(), "systemctl restart systemd-journald.service") {
		t.Errorf("calls:\n%s", e.calls())
	}
	// once the key exists the script does nothing, and the verification key the operator took away is not made again
	if err := os.WriteFile(filepath.Join(jdir, "fss"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if out, rc := e.run(t, "osbc-journal-seal", rw); rc != 0 {
		t.Fatalf("second run rc %d: %s", rc, out)
	}
	if _, err := os.Stat(key); err == nil {
		t.Error("the verification key was made again")
	}
}

func TestTheJournalIsSealedAndTheLogDriveIsAnOptionalMount(t *testing.T) {
	j, _ := os.ReadFile("journald-osbc-appliance.conf")
	if !strings.Contains(string(j), "\nSeal=yes\n") {
		t.Error("the journal is not sealed")
	}
	// a mount in the image that waits for a drive that is not there fails the journal flush (it requires the mount): the entry is made
	// by osbc-logdisk, when there is a drive
	fs, _ := os.ReadFile("fstab-osbc-appliance")
	if strings.Contains(string(fs), "/var/log/journal") {
		t.Errorf("the image's fstab has an entry for the log drive:\n%s", fs)
	}
	c, _ := os.ReadFile("Containerfile")
	for _, want := range []string{"COPY osbc-logdisk osbc-journal-sizing osbc-journal-seal /usr/sbin/", "COPY osbc-journal-sizing.service osbc-journal-seal.service /usr/lib/systemd/system/", "osbc-journal-seal.service osbc-journal-sizing.service"} {
		if !strings.Contains(string(c), want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
}

func TestTheSealingKeyThatIsStillThereIsReportedAndNotReplaced(t *testing.T) {
	e := newScriptEnv(t)
	key := filepath.Join(e.dir, "journal-verification-key")
	if err := os.WriteFile(key, []byte("the first key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.fake(t, "journalctl", `echo another`)
	e.fake(t, "systemctl", ``)
	out, rc := e.run(t, "osbc-journal-seal", map[string]string{"/root/journal-verification-key": key})
	if rc != 0 || !strings.Contains(out, "WARNING") {
		t.Errorf("rc %d: %s", rc, out)
	}
	if b, _ := os.ReadFile(key); string(b) != "the first key\n" { //nolint:gosec // a test file
		t.Errorf("the key was overwritten: %q", b)
	}
	if strings.Contains(e.calls(), "setup-keys") {
		t.Error("a new key was made")
	}
}

func TestASealingKeyNobodyHasLeavesNoSealingState(t *testing.T) {
	e := newScriptEnv(t)
	mid := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(filepath.Join(e.dir, "machine-id"), []byte(mid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jdir := filepath.Join(e.dir, "journal", mid)
	if err := os.MkdirAll(jdir, 0o750); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(e.dir, "journal-verification-key")
	// the command makes the state and then fails to give the key
	e.fake(t, "journalctl", `touch "`+filepath.Join(jdir, "fss")+`"; exit 1`)
	e.fake(t, "systemctl", ``)
	rw := map[string]string{"/etc/machine-id": filepath.Join(e.dir, "machine-id"), "/var/log/journal": filepath.Join(e.dir, "journal"), "/root/journal-verification-key": key}
	if _, rc := e.run(t, "osbc-journal-seal", rw); rc == 0 {
		t.Error("said it worked")
	}
	for _, p := range []string{key, filepath.Join(jdir, "fss")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was left: the journal would be sealed with a key nobody has", p)
		}
	}
}

// The sealing and the place of the journal are the image's (50-osbc-appliance.conf): a drop-in anywhere that switches them off is said at every boot.
func TestTheBootWarnsWhenTheEffectiveJournalConfigurationIsNotSealedAndOnDisk(t *testing.T) {
	cases := map[string]struct {
		analyze string
		warn    []string
	}{
		"as the image has it":  {"[Journal]\nStorage=persistent\nSeal=yes\n", nil},
		"last assignment wins": {"[Journal]\nSeal=no\nSeal=yes\n#Storage=auto\nStorage=persistent\n", nil},
		"seal off":             {"[Journal]\nStorage=persistent\nSeal=no\n", []string{"Seal=yes"}},
		"in memory":            {"[Journal]\nStorage=volatile\nSeal=yes\n", []string{"Storage=persistent"}},
		"seal commented out":   {"[Journal]\nStorage=persistent\n#Seal=yes\n", []string{"Seal=yes"}},
	}
	for name, c := range cases {
		e := newScriptEnv(t)
		key := filepath.Join(e.dir, "journal-verification-key")
		if err := os.WriteFile(key, []byte("k\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		e.fake(t, "systemd-analyze", "printf '"+strings.ReplaceAll(c.analyze, "\n", "\\n")+"'")
		e.fake(t, "journalctl", ``)
		e.fake(t, "systemctl", ``)
		out, rc := e.run(t, "osbc-journal-seal", map[string]string{"/root/journal-verification-key": key})
		if rc != 0 {
			t.Errorf("%s: the check must not fail the unit: rc %d: %s", name, rc, out)
		}
		if !strings.Contains(e.calls(), "systemd-analyze cat-config systemd/journald.conf") {
			t.Errorf("%s: the effective configuration was not read:\n%s", name, e.calls())
		}
		for _, w := range c.warn {
			if !strings.Contains(out, "WARNING") || !strings.Contains(out, w) {
				t.Errorf("%s: no warning naming %s: %q", name, w, out)
			}
		}
		if c.warn == nil && strings.Contains(out, "effective journal configuration") {
			t.Errorf("%s: a warning for a good configuration: %q", name, out)
		}
	}
}

// The ACLs are removed at every boot, not only when the image is built: a machine that was upgraded or restored has them.
func TestTheBootRemovesTheACLsOfTheJournalWhereTheDirectoriesAre(t *testing.T) {
	e := newScriptEnv(t)
	e.fake(t, "setfacl", ``)
	v, r := filepath.Join(e.dir, "var-journal"), filepath.Join(e.dir, "run-journal")
	if err := os.MkdirAll(v, 0o750); err != nil {
		t.Fatal(err)
	}
	rw := map[string]string{"/var/log/journal": v, "/run/log/journal": r}
	if out, rc := e.run(t, "osbc-journal-acl", rw); rc != 0 {
		t.Fatalf("rc %d: %s", rc, out)
	}
	if !strings.Contains(e.calls(), "setfacl -R -b "+v) || strings.Contains(e.calls(), r) {
		t.Errorf("only the directory that is there is cleaned:\n%s", e.calls())
	}
	// a failing setfacl and a host without it do not stop the boot
	e.fake(t, "setfacl", `exit 1`)
	if out, rc := e.run(t, "osbc-journal-acl", rw); rc != 0 || !strings.Contains(out, "WARNING") {
		t.Errorf("a failed setfacl: rc %d: %s", rc, out)
	}
	e2 := newScriptEnv(t)
	if _, err := exec.LookPath("setfacl"); err == nil {
		t.Skip("the host has setfacl")
	}
	if out, rc := e2.run(t, "osbc-journal-acl", rw); rc != 0 {
		t.Errorf("without setfacl: rc %d: %s", rc, out)
	}
}

func TestTheAclUnitRunsBeforeTheJournalIsFlushedAndIsInstalledAndEnabled(t *testing.T) {
	b, err := os.ReadFile("osbc-journal-acl.service")
	if err != nil {
		t.Fatal(err)
	}
	u := "\n" + string(b)
	for _, want := range []string{"\nType=oneshot\n", "\nExecStart=/usr/sbin/osbc-journal-acl\n", "\nDefaultDependencies=no\n", "\nAfter=local-fs.target\n",
		"\nBefore=systemd-journal-flush.service sysinit.target\n", "\nConflicts=shutdown.target\n", "\nWantedBy=sysinit.target\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("osbc-journal-acl.service lacks %q", strings.TrimSpace(want))
		}
	}
	c, _ := os.ReadFile("Containerfile")
	for _, want := range []string{"COPY osbc-journal-acl /usr/sbin/", "COPY osbc-journal-acl.service /usr/lib/systemd/system/", "/usr/sbin/osbc-journal-acl", "systemctl enable osbc-journal-acl.service"} {
		if !strings.Contains(string(c), want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
}

// The helper writes its own directory, and the drop-in of journald is a link to the file in it: journald reads a link that leads to a file, and a link
// that leads nowhere (no logging section) is no drop-in at all (verified with systemd 252 of Rocky 9: systemd-analyze cat-config shows no change).
func TestTheRetentionDropInIsALinkToTheFileOfTheHelper(t *testing.T) {
	c, _ := os.ReadFile("Containerfile")
	if !strings.Contains(string(c), "ln -s /etc/osbc-journal/retention.conf /etc/systemd/journald.conf.d/61-osbc-retention.conf") {
		t.Error("the Containerfile does not link the drop-in to /etc/osbc-journal/retention.conf")
	}
	if !strings.Contains(string(c), "install -d -m 0755 /etc/systemd/journald.conf.d") {
		t.Error("the Containerfile does not make the directory of the link")
	}
}
