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
	// coreutils timeout (not on every host that runs the tests): the scripts use it, a fake that runs the command stands in
	e.fake(t, "timeout", `shift; exec "$@"`)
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
	for _, want := range []string{"COPY appliance/osbc-logdisk appliance/osbc-journal-sizing appliance/osbc-journal-seal /usr/sbin/", "COPY appliance/osbc-journal-sizing.service appliance/osbc-journal-seal.service /usr/lib/systemd/system/", "osbc-journal-seal.service osbc-journal-sizing.service"} {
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

// The sealing and the place of the journal are the image's (99-osbc-enforce.conf, 50-osbc-appliance.conf). A drop-in anywhere that switches them off is
// said in the journal each time journald starts. The effective configuration is read as journald reads it: spaces around the name and the value, a name in
// another section, a comment, the other spellings of yes.
func TestTheJournalCheckWarnsWhenTheEffectiveConfigurationIsNotSealedAndOnDisk(t *testing.T) {
	cases := map[string]struct {
		analyze string
		warn    []string
	}{
		"as the image has it":    {"[Journal]\nStorage=persistent\nSeal=yes\n", nil},
		"last assignment wins":   {"[Journal]\nSeal=no\nSeal=yes\n#Storage=auto\nStorage=persistent\n", nil},
		"true and on and 1":      {"[Journal]\nStorage=persistent\nSeal=true\n[Journal]\nSeal=on\n[Journal]\nSeal=1\n", nil},
		"spaces around the sign": {"[Journal]\nStorage = persistent\n  Seal  =  yes  \n", nil},
		"upper case":             {"[Journal]\nStorage=Persistent\nSeal=YES\n", nil},
		"another section":        {"[Other]\nSeal=no\n[Journal]\nStorage=persistent\nSeal=yes\n", nil},
		"seal off":               {"[Journal]\nStorage=persistent\nSeal=no\n", []string{"Seal=yes"}},
		"seal off with spaces":   {"[Journal]\nStorage=persistent\nSeal = no\n", []string{"Seal=yes"}},
		"seal off, indented":     {"[Journal]\nStorage=persistent\n\t Seal\t=\tfalse\n", []string{"Seal=yes"}},
		"seal off later":         {"[Journal]\nStorage=persistent\nSeal=yes\n[Journal]\n Seal =off\n", []string{"Seal=yes"}},
		"in memory":              {"[Journal]\nStorage=volatile\nSeal=yes\n", []string{"Storage=persistent"}},
		"in memory with spaces":  {"[Journal]\nStorage = volatile\nSeal=yes\n", []string{"Storage=persistent"}},
		"auto":                   {"[Journal]\nStorage=auto\nSeal=yes\n", []string{"Storage=persistent"}},
		"seal commented out":     {"[Journal]\nStorage=persistent\n#Seal=yes\n; Seal=yes\n", []string{"Seal=yes"}},
		"seal reset to empty":    {"[Journal]\nStorage=persistent\nSeal=yes\nSeal=\n", []string{"Seal=yes"}},
		"set in another section": {"[Other]\nSeal=yes\nStorage=persistent\n", []string{"Seal=yes", "Storage=persistent"}},
	}
	for name, c := range cases {
		e := newScriptEnv(t)
		e.fake(t, "systemd-analyze", "printf '"+strings.ReplaceAll(c.analyze, "\n", "\\n")+"'")
		out, rc := e.run(t, "osbc-journal-check", nil)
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
		if c.warn == nil && strings.Contains(out, "WARNING") {
			t.Errorf("%s: a warning for a good configuration: %q", name, out)
		}
	}
	e := newScriptEnv(t)
	if out, rc := e.run(t, "osbc-journal-check", nil); rc != 0 || !strings.Contains(out, "WARNING") {
		t.Errorf("without systemd-analyze the configuration is not known and that is said: rc %d: %s", rc, out)
	}
}

// journald is checked at every start, not only at boot: a drop-in that comes later is found by the next restart.
func TestTheCheckRunsAfterEveryStartOfJournaldAndTheEffectiveConfigurationIsEnforced(t *testing.T) {
	d, err := os.ReadFile("systemd-journald-osbc-check.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains("\n"+string(d), "\n[Service]\nExecStartPost=-/usr/sbin/osbc-journal-check\n") {
		t.Errorf("the drop-in of the journald unit:\n%s", d)
	}
	enforce := nonComment(t, "journald-osbc-enforce.conf")
	if strings.Join(enforce, ",") != "[Journal],Seal=yes,Storage=persistent" {
		t.Errorf("the enforcing drop-in: %v", enforce)
	}
	c, _ := os.ReadFile("Containerfile")
	for _, want := range []string{
		"COPY appliance/journald-osbc-enforce.conf /usr/lib/systemd/journald.conf.d/99-osbc-enforce.conf",
		"COPY appliance/systemd-journald-osbc-check.conf /usr/lib/systemd/system/systemd-journald.service.d/50-osbc-check.conf",
		"osbc-journal-check", "osbc-journal-retention",
	} {
		if !strings.Contains(string(c), want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
}

// The helper that installs the configuration writes a number and nothing else. The root unit it starts makes the drop-in of journald from that number, so
// nothing the helper writes can be a setting of journald (Seal=, Storage=, the limits).
func TestTheRetentionUnitMakesTheDropInFromANumberOnly(t *testing.T) {
	run := func(t *testing.T, content *string, existing bool) (e *scriptEnv, dst, out string, rc int) {
		t.Helper()
		e = newScriptEnv(t)
		src := filepath.Join(e.dir, "retention_days")
		dst = filepath.Join(e.dir, "dropins", "61-osbc-retention.conf")
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if existing {
			if err := os.WriteFile(dst, []byte("[Journal]\nMaxRetentionSec=45day\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if content != nil {
			if err := os.WriteFile(src, []byte(*content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		e.fake(t, "systemctl", ``)
		out, rc = e.run(t, "osbc-journal-retention", map[string]string{"/etc/osbc-journal/retention_days": src, "/etc/systemd/journald.conf.d/61-osbc-retention.conf": dst})
		return e, dst, out, rc
	}
	for _, v := range []string{"7", "30", "90", "3650"} {
		in := v + "\n"
		e, dst, out, rc := run(t, &in, false)
		b, _ := os.ReadFile(dst) //nolint:gosec // a test file
		if rc != 0 || string(b) != "[Journal]\nMaxRetentionSec="+v+"day\n" {
			t.Errorf("%s: rc %d, %q: %s", v, rc, b, out)
		}
		if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode %v %v", v, fi, err)
		}
		if !strings.Contains(e.calls(), "systemctl restart systemd-journald.service") {
			t.Errorf("%s: journald was not restarted:\n%s", v, e.calls())
		}
		if ents, _ := os.ReadDir(filepath.Dir(dst)); len(ents) != 1 {
			t.Errorf("%s: a temporary file was left: %v", v, ents)
		}
	}
	// anything that is not a number of 7 to 3650: nothing is changed, nothing is restarted, and the unit fails so that the apply can say so
	for name, in := range map[string]string{
		"too low": "6\n", "too high": "3651\n", "zero": "0\n", "letters": "abc\n", "unit": "90day\n", "negative": "-30\n", "empty": "\n", "spaces": " 90\n",
		"a setting": "90\nSeal=no\n", "two lines": "3\n0\n", "two lines, no end": "3\n0", "empty line": "\n90\n", "another section": "90\n[Journal]\nSeal=no\n", "long": "00000090\n", "float": "9.5\n", "plus": "+30\n", "hex": "0x20\n",
	} {
		e, dst, out, rc := run(t, &in, true)
		b, _ := os.ReadFile(dst) //nolint:gosec // a test file
		if rc == 0 || string(b) != "[Journal]\nMaxRetentionSec=45day\n" || strings.Contains(e.calls(), "restart") || !strings.Contains(out, "WARNING") {
			t.Errorf("%s: rc %d, drop-in %q, calls %q, out %q", name, rc, b, e.calls(), out)
		}
	}
	// the drop-in holds the value already: nothing is written and journald is not restarted (the unit is started at every apply)
	same := "90\n"
	{
		e := newScriptEnv(t)
		src := filepath.Join(e.dir, "retention_days")
		dst := filepath.Join(e.dir, "dropins", "61-osbc-retention.conf")
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(src, []byte(same), 0o600)
		_ = os.WriteFile(dst, []byte("[Journal]\nMaxRetentionSec=90day\n"), 0o644) //nolint:gosec // a test file
		e.fake(t, "systemctl", ``)
		out, rc := e.run(t, "osbc-journal-retention", map[string]string{"/etc/osbc-journal/retention_days": src, "/etc/systemd/journald.conf.d/61-osbc-retention.conf": dst})
		if rc != 0 || strings.Contains(e.calls(), "restart") {
			t.Errorf("an unchanged retention restarted journald: rc %d %q %s", rc, e.calls(), out)
		}
		if ents, _ := os.ReadDir(filepath.Dir(dst)); len(ents) != 1 {
			t.Errorf("a temporary file was left: %v", ents)
		}
		// and with no retention and no drop-in
		_ = os.Remove(src)
		_ = os.Remove(dst)
		if _, rc := e.run(t, "osbc-journal-retention", map[string]string{"/etc/osbc-journal/retention_days": src, "/etc/systemd/journald.conf.d/61-osbc-retention.conf": dst}); rc != 0 || strings.Contains(e.calls(), "restart") {
			t.Errorf("nothing to do restarted journald: %q", e.calls())
		}
	}
	// absent: the section was removed, and the image's 30 days apply again (the file is removed, journald restarted)
	e, dst, _, rc := run(t, nil, true)
	if _, err := os.Stat(dst); err == nil || rc != 0 || !strings.Contains(e.calls(), "restart systemd-journald.service") {
		t.Errorf("absent: rc %d, calls %q", rc, e.calls())
	}
}

// The file is read once, under a time limit (a FIFO put in its place cannot hang the unit), and the directory of the drop-in is not made by the script.
func TestTheRetentionScriptReadsTheFileOnceUnderATimeLimit(t *testing.T) {
	b, err := os.ReadFile("osbc-journal-retention")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `timeout 5 head -c 6 -- "$src"`) || strings.Count(string(b), `"$src"`) < 3 || strings.Contains(string(b), "wc -l") || strings.Contains(string(b), "mkdir") {
		t.Errorf("the script reads the file more than once, or without a limit, or makes the directory:\n%s", b)
	}
	e := newScriptEnv(t)
	src := filepath.Join(e.dir, "retention_days")
	dst := filepath.Join(e.dir, "61.conf")
	_ = os.WriteFile(src, []byte("90\n"), 0o600)
	e.fake(t, "systemctl", ``)
	e.fake(t, "timeout", `shift; exec "$@"`)
	if _, rc := e.run(t, "osbc-journal-retention", map[string]string{"/etc/osbc-journal/retention_days": src, "/etc/systemd/journald.conf.d/61-osbc-retention.conf": dst}); rc != 0 || !strings.Contains(e.calls(), "timeout 5 head -c 6 -- "+src) {
		t.Errorf("rc %d, calls %q", rc, e.calls())
	}
}

func TestTheJournalCheckRunsSystemdAnalyzeUnderATimeLimit(t *testing.T) {
	e := newScriptEnv(t)
	e.fake(t, "timeout", `shift; exec "$@"`)
	e.fake(t, "systemd-analyze", `printf '[Journal]\nSeal=yes\nStorage=persistent\n'`)
	if out, rc := e.run(t, "osbc-journal-check", nil); rc != 0 || strings.Contains(out, "WARNING") || !strings.Contains(e.calls(), "timeout 10 systemd-analyze cat-config") {
		t.Errorf("rc %d: %s\n%s", rc, out, e.calls())
	}
	// a hung systemd-analyze (timeout answers 124) is a warning, never a failure of the start of journald
	e = newScriptEnv(t)
	e.fake(t, "timeout", `exit 124`)
	if out, rc := e.run(t, "osbc-journal-check", nil); rc != 0 || !strings.Contains(out, "WARNING") {
		t.Errorf("rc %d: %s", rc, out)
	}
}

func TestTheRetentionUnitIsHardenedAndWritesOnlyTheDropIns(t *testing.T) {
	b, err := os.ReadFile("osbc-journal-retention.service")
	if err != nil {
		t.Fatal(err)
	}
	u := "\n" + string(b)
	for _, want := range []string{"\nType=oneshot\n", "\nExecStart=/usr/sbin/osbc-journal-retention\n", "\nCapabilityBoundingSet=\n", "\nNoNewPrivileges=yes\n",
		"\nProtectSystem=strict\n", "\nReadWritePaths=-/etc/systemd/journald.conf.d\n", "\nPrivateTmp=yes\n", "\nProtectHome=yes\n", "\nIPAddressDeny=any\n",
		"\nRestrictAddressFamilies=AF_UNIX\n", "\nSystemCallFilter=@system-service\n", "\nProtectKernelModules=yes\n", "\nLockPersonality=yes\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("osbc-journal-retention.service lacks %q", strings.TrimSpace(want))
		}
	}
	if strings.Contains(u, "\n[Install]") {
		t.Error("the unit is started by the helper, not at boot (the drop-in it made stays)")
	}
	c, _ := os.ReadFile("Containerfile")
	for _, want := range []string{"COPY appliance/osbc-journal-check appliance/osbc-journal-retention /usr/sbin/", "COPY appliance/osbc-journal-retention.service /usr/lib/systemd/system/", "install -d -m 0755 /etc/systemd/journald.conf.d /etc/osbc-journal"} {
		if !strings.Contains(string(c), want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
	// no link: a link would make the file of the helper a drop-in of journald
	if strings.Contains(string(c), "ln -s /etc/osbc-journal") {
		t.Error("the Containerfile links the helper's file into the drop-ins of journald")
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
	for _, want := range []string{"\nType=oneshot\n", "\nExecStart=/usr/sbin/osbc-journal-acl\n", "\nDefaultDependencies=no\n", "\nRequiresMountsFor=/var/log/journal\n",
		"\nBefore=systemd-journal-flush.service sysinit.target\n", "\nConflicts=shutdown.target\n", "\nWantedBy=sysinit.target\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("osbc-journal-acl.service lacks %q", strings.TrimSpace(want))
		}
	}
	c, _ := os.ReadFile("Containerfile")
	for _, want := range []string{"COPY appliance/osbc-journal-acl /usr/sbin/", "COPY appliance/osbc-journal-acl.service /usr/lib/systemd/system/", "/usr/sbin/osbc-journal-acl", "systemctl enable osbc-journal-acl.service"} {
		if !strings.Contains(string(c), want) {
			t.Errorf("the Containerfile lacks %q", want)
		}
	}
}
