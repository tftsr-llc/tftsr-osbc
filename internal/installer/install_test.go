// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// rig is a machine whose programs are recorded and do nothing, with a target that holds the files of the image the installer changes.
type rig struct {
	Env
	calls []string
	stdin map[string]string
	fail  string // the start of a command that fails
	fail2 string // and of another
}

func newRig(t *testing.T) *rig {
	t.Helper()
	d := t.TempDir()
	r := &rig{stdin: map[string]string{}}
	r.Env = Env{Source: "/run/osbc/image", Target: filepath.Join(d, "target"), ESP: filepath.Join(d, "esp"), Chown: func(string, string) error { return nil }, NewUUID: func() (string, error) { return "0f0e0d0c-0b0a-4908-8706-050403020100", nil }}
	for p, s := range map[string]string{
		"etc/fstab":           "LABEL=osbc-root  /  xfs  defaults  0 0\n",
		"boot/grub2/grub.cfg": "search --no-floppy --label osbc-root --set=root\nlinux /boot/vmlinuz-1 root=LABEL=osbc-root rw\n",
	} {
		f := filepath.Join(r.Target, p)
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.Run = func(_ context.Context, stdin string, argv ...string) error {
		l := strings.Join(argv, " ")
		r.calls = append(r.calls, l)
		r.stdin[l] = stdin
		if r.fail != "" && strings.HasPrefix(l, r.fail) || r.fail2 != "" && strings.HasPrefix(l, r.fail2) {
			return errors.New("it failed")
		}
		return nil
	}
	return r
}

func answers(t *testing.T) Answers {
	t.Helper()
	a, out, err := answer(t, host(), single()...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return a
}

func (r *rig) at(t *testing.T, start string) int {
	t.Helper()
	i := slices.IndexFunc(r.calls, func(c string) bool { return strings.HasPrefix(c, start) })
	if i < 0 {
		t.Fatalf("%q was not run:\n%s", start, strings.Join(r.calls, "\n"))
	}
	return i
}

func (r *rig) file(t *testing.T, p string, mode os.FileMode) string {
	t.Helper()
	f := filepath.Join(r.Target, p)
	fi, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != mode {
		t.Errorf("%s has the mode %04o, not %04o", p, fi.Mode().Perm(), mode)
	}
	b, err := os.ReadFile(f) //nolint:gosec // a test file
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTheStepsAreInTheOrderThatIsSafe(t *testing.T) {
	r := newRig(t)
	if err := Install(context.Background(), r.Env, answers(t), nil); err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, c := range []string{"sfdisk ", "udevadm wait --settle --timeout=30 /dev/sda1 /dev/sda2 /dev/sda3", "dd if=/dev/zero of=/dev/sda1 ", "mkfs.vfat ", "mkfs.xfs ", "mount /dev/sda3 ", "mount /dev/sda2 ", "dd if=/dev/zero of=/dev/sda ", "cp -a", "mount --bind /dev ", "chroot " + r.Target + " systemd-tmpfiles ", "chroot " + r.Target + " chpasswd", "chroot " + r.Target + " systemctl enable ", "umount " + r.Target + "/sys", "setfiles ", "sync", "grub2-install ", "install -D ", "umount " + r.ESP, "umount " + r.Target} {
		i := last + 1 + slices.IndexFunc(r.calls[last+1:], func(l string) bool { return strings.HasPrefix(l, c) })
		if i <= last {
			t.Errorf("%q runs too early", c)
		}
		last = i
	}
	for i, c := range r.calls { // the one disk that was chosen, and no other
		if strings.Contains(c, "/dev/sdb") || strings.Contains(c, "/dev/sdc") {
			t.Errorf("%d: %s", i, c)
		}
	}
}

func TestThePartitionsOfDisksWhoseNamesEndInADigit(t *testing.T) {
	for d, want := range map[string]string{"/dev/sda": "/dev/sda3", "/dev/vdb": "/dev/vdb3", "/dev/nvme0n1": "/dev/nvme0n1p3", "/dev/mmcblk0": "/dev/mmcblk0p3"} {
		if got := partition(d, 3); got != want {
			t.Errorf("%s: %s", d, got)
		}
	}
}

// An older OSBC disk in the same machine has the same label: the new system must find its own.
func TestTheSystemFindsItsOwnDisk(t *testing.T) {
	r := newRig(t)
	if err := Install(context.Background(), r.Env, answers(t), nil); err != nil {
		t.Fatal(err)
	}
	const id = "0f0e0d0c-0b0a-4908-8706-050403020100"
	if c := r.calls[r.at(t, "mkfs.xfs ")]; !strings.Contains(c, "uuid="+id) {
		t.Error(c)
	}
	esp, err := os.ReadFile(filepath.Join(r.ESP, "EFI/rocky/grub.cfg"))
	if err != nil {
		t.Fatal(err)
	}
	for n, s := range map[string]string{"fstab": r.file(t, "etc/fstab", 0o644), "grub.cfg": r.file(t, "boot/grub2/grub.cfg", 0o600), "the one of UEFI": string(esp)} {
		if strings.Contains(s, "osbc-root") || !strings.Contains(s, id) {
			t.Errorf("%s: %s", n, s)
		}
	}
	// an image whose files are not the ones the installer knows is not installed with a boot that may find another disk
	r = newRig(t)
	if err := os.WriteFile(filepath.Join(r.Target, "etc/fstab"), []byte("/dev/sda1 / xfs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Install(context.Background(), r.Env, answers(t), nil); err == nil {
		t.Error("an fstab without the label was taken")
	}
}

func TestThePasswordIsInNoCommandAndNoFile(t *testing.T) {
	r := newRig(t)
	a := answers(t)
	if err := Install(context.Background(), r.Env, a, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(r.calls, "\n"), goodPassword) {
		t.Error("the password is in a command")
	}
	if err := filepath.WalkDir(filepath.Dir(r.Target), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // a test file
		if strings.Contains(string(b), goodPassword) {
			t.Errorf("the password is in %s", p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	web := r.calls[slices.IndexFunc(r.calls, func(c string) bool { return strings.Contains(c, "osbc-api user create") })]
	if r.stdin[web] != goodPassword+"\n" || !strings.Contains(web, "-name admin -role admin") || !strings.Contains(web, "runuser -u osbc") {
		t.Errorf("%s with %q", web, r.stdin[web])
	}
	con := r.calls[slices.IndexFunc(r.calls, func(c string) bool { return strings.HasSuffix(c, " chpasswd") })]
	if r.stdin[con] != "osbcadmin:"+goodPassword+"\n" {
		t.Errorf("%s with %q", con, r.stdin[con])
	}
}

func TestTheFilesOfTheHost(t *testing.T) {
	r := newRig(t)
	if err := Install(context.Background(), r.Env, answers(t), nil); err != nil {
		t.Fatal(err)
	}
	if s := r.file(t, "etc/hostname", 0o644); s != "sbc-east-1\n" {
		t.Errorf("%q", s)
	}
	if s := r.file(t, "etc/NetworkManager/system-connections/osbc-eno1.nmconnection", 0o600); !strings.Contains(s, "address1=10.0.0.5/24,10.0.0.1") {
		t.Error(s)
	}
	if s := r.file(t, "etc/NetworkManager/conf.d/90-osbc-dns.conf", 0o644); !strings.Contains(s, "servers=10.0.0.2,10.0.0.3\n") {
		t.Error(s)
	}
	if s := r.file(t, "etc/osbc-console/osbcadmin.keys", 0o600); s != goodKey+"\n" {
		t.Errorf("%q", s)
	}
	if !slices.ContainsFunc(r.calls, func(c string) bool { return strings.HasSuffix(c, " /usr/libexec/osbc-console-helper sync-keys") }) {
		t.Error("the file that sshd reads is not made")
	}
	// the account of the console has no way to root and no shell: the package makes it, and nothing here gives it more
	for _, f := range []string{"etc/sudoers.d", "home/osbcadmin"} {
		if _, err := os.Stat(filepath.Join(r.Target, f)); err == nil {
			t.Errorf("%s was made", f)
		}
	}
	if c := strings.Join(r.calls, "\n"); strings.Contains(c, "useradd") || strings.Contains(c, "wheel") || strings.Contains(c, "bash") {
		t.Error(c)
	}
	if s := r.file(t, "etc/osbc-api/osbc-api.conf", 0o640); s != "OSBC_API_ARGS=-listen 10.0.0.5:8443 -cert /etc/osbc-api/api.crt -key /etc/osbc-api/api.key -allow 10.0.0.0/24\n" {
		t.Errorf("%q", s)
	}
	p, err := tls.X509KeyPair([]byte(r.file(t, "etc/osbc-api/api.crt", 0o644)), []byte(r.file(t, "etc/osbc-api/api.key", 0o600)))
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(p.Certificate[0])
	if err != nil || c.VerifyHostname("10.0.0.5") != nil || c.VerifyHostname("sbc-east-1") != nil || c.IsCA {
		t.Errorf("%v %+v", err, c)
	}
	r.file(t, "etc/cloud/cloud-init.disabled", 0o644)
	if s := r.file(t, "var/lib/osbc-firstboot/config.json", 0o600); !strings.Contains(s, "192.0.2.10") {
		t.Error(s)
	}
}

func TestWithoutAnSSHKeyThereIsNoKeyFile(t *testing.T) {
	r := newRig(t)
	a := answers(t)
	a.SSHKey = ""
	if err := Install(context.Background(), r.Env, a, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.Target, "etc/osbc-console/osbcadmin.keys")); err == nil {
		t.Error("a key file was made")
	}
}

// A step that fails stops the installation, says which step it was, and leaves nothing mounted; the boot loader is not reached.
func TestAFailedStepStopsAndCleansUp(t *testing.T) {
	for _, f := range []string{"sfdisk", "mkfs.vfat", "mkfs.xfs", "mount /dev/sda3", "cp -a", "mount --bind", "chroot", "grub2-install", "setfiles", "sync"} {
		r := newRig(t)
		r.fail = f
		err := Install(context.Background(), r.Env, answers(t), nil)
		if err == nil {
			t.Errorf("%s: the installation went on", f)
			continue
		}
		if f != "grub2-install" && slices.ContainsFunc(r.calls, func(c string) bool { return strings.HasPrefix(c, "grub2-install") }) {
			t.Errorf("%s: the disk was made bootable all the same", f)
		}
		wiped := r.calls[len(r.calls)-1] == "wipefs --all /dev/sda"
		if f == "sfdisk" && wiped {
			t.Error("sfdisk refused the disk, and it was cleared all the same")
		}
		if f != "sfdisk" && !wiped {
			t.Errorf("%s: a disk with half a system is left: %s", f, r.calls[len(r.calls)-1])
		}
		mounted, un := 0, 0
		for _, c := range r.calls {
			if strings.HasPrefix(c, "mount ") && (r.fail == "sync" || !strings.HasPrefix(c, r.fail)) {
				mounted++
			}
			if strings.HasPrefix(c, "umount ") {
				un++
			}
		}
		if un != mounted {
			t.Errorf("%s: %d mounts and %d unmounts", f, mounted, un)
		}
	}
}

// What cannot be unmounted may not be written whole: that is not a finished installation.
func TestAFailedUnmountIsAFailure(t *testing.T) {
	r := newRig(t)
	r.fail = "umount"
	if err := Install(context.Background(), r.Env, answers(t), nil); err == nil {
		t.Error("it was called finished")
	}
}

// The firewall must be there at the first start, before any link is up: it does not wait for the first configuration to be applied.
func TestTheFirewallIsThereFromTheFirstStart(t *testing.T) {
	r := newRig(t)
	if err := Install(context.Background(), r.Env, answers(t), nil); err != nil {
		t.Fatal(err)
	}
	if s := r.file(t, "etc/osbc-firewall/osbc.nft", 0o600); !strings.Contains(s, "eno1") || !strings.Contains(s, "eno2") || !strings.Contains(s, "10.0.0.0/24") {
		t.Error(s)
	}
}

// The name of a disk can go to another one while the operator answers.
func TestADiskThatChangedIsNotErased(t *testing.T) {
	r := newRig(t)
	r.CheckDisk = func(d Disk) error {
		if d.Path != "/dev/sda" {
			t.Error(d)
		}
		return errors.New("it is another disk now")
	}
	if err := Install(context.Background(), r.Env, answers(t), nil); err == nil || len(r.calls) != 0 {
		t.Errorf("%v %v", err, r.calls)
	}
	ds, err := parseDisks([]byte(lsblk))
	if err != nil {
		t.Fatal(err)
	}
	if err := SameDisk([]byte(lsblk), ds[0]); err != nil {
		t.Error(err)
	}
	other := ds[0]
	other.Serial = "another"
	if SameDisk([]byte(lsblk), other) == nil {
		t.Error("a disk with another serial number was taken for the one that was chosen")
	}
	if SameDisk([]byte(strings.Replace(lsblk, `"label":null,"mountpoints":[null]},`, `"label":null,"mountpoints":["/mnt"]},`, 1)), ds[0]) == nil {
		t.Error("a disk that is in use now was taken")
	}
}

// The disk of a failed installation is cleared only when the name is still its own, and the operator hears when it could not be.
func TestOnlyTheChosenDiskIsClearedAfterAFailure(t *testing.T) {
	for name, spoil := range map[string]func(r *rig){
		"another disk has the name": func(r *rig) { // while the system is copied
			r.StillDisk = func(Disk) error {
				if slices.ContainsFunc(r.calls, func(c string) bool { return strings.HasPrefix(c, "cp -a") }) {
					return errors.New("another disk")
				}
				return nil
			}
		},
		"it is still mounted":  func(r *rig) { r.fail2 = "umount" },
		"it cannot be cleared": func(r *rig) { r.fail2 = "wipefs" },
	} {
		r := newRig(t)
		r.fail = "cp -a"
		spoil(r)
		err := Install(context.Background(), r.Env, answers(t), nil)
		if err == nil || !strings.Contains(err.Error(), "HALF A SYSTEM IS LEFT") || !strings.Contains(err.Error(), "copying the system") {
			t.Errorf("%s: %v", name, err)
		}
		if r.fail2 != "wipefs" && slices.ContainsFunc(r.calls, func(c string) bool { return strings.HasPrefix(c, "wipefs") }) {
			t.Errorf("%s: it was cleared", name)
		}
	}
	ds, err := parseDisks([]byte(lsblk))
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	d.Holds = "3 partitions" // what the installer wrote since
	if err := StillDisk([]byte(lsblk), d); err != nil {
		t.Error(err)
	}
	for _, o := range []Disk{{Path: d.Path, Size: d.Size, Model: d.Model, Serial: "x"}, {Path: d.Path, Size: d.Size, Model: d.Model, HCTL: "9:0:0:0"}, {Path: d.Path, Size: d.Size + 1, Model: d.Model}} {
		if StillDisk([]byte(lsblk), o) == nil {
			t.Errorf("%+v was taken for the disk", o)
		}
	}
}

// A write error comes after cp has ended: each part is synced by itself, because a sync of everything does not report it.
func TestAWriteErrorOfTheDiskIsNoticed(t *testing.T) {
	r := newRig(t)
	if err := Install(context.Background(), r.Env, answers(t), nil); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(r.calls, "sync") {
		t.Error("a sync that reports nothing")
	}
	last := func(start string) int {
		at := -1
		for i, c := range r.calls {
			if strings.HasPrefix(c, start) {
				at = i
			}
		}
		return at
	}
	for _, c := range []string{"sync --file-system " + r.Target, "sync --file-system " + r.ESP, "sync /dev/sda"} {
		if i := r.at(t, c); i != r.at(t, "cp -a")+1 && i > r.at(t, "mount --bind") {
			t.Errorf("%s does not follow the copy", c)
		}
		if last(c) < last("install -D") || last(c) < last("grub2-install") || last(c) < last("setfiles") {
			t.Errorf("%s does not come after the last thing that is written", c)
		}
		r2 := newRig(t)
		r2.fail = strings.NewReplacer(r.Target, r2.Target, r.ESP, r2.ESP).Replace(c)
		if err := Install(context.Background(), r2.Env, answers(t), nil); err == nil || !strings.Contains(err.Error(), "did not write everything") {
			t.Errorf("%s: %v", c, err)
		}
	}
}

// The name is asked once more before the first program that writes to a partition by its name.
func TestADiskThatChangedAfterThePartitioningIsNotWritten(t *testing.T) {
	r := newRig(t)
	r.StillDisk = func(Disk) error { return errors.New("another disk") }
	if err := Install(context.Background(), r.Env, answers(t), nil); err == nil || !strings.HasPrefix(r.calls[len(r.calls)-1], "udevadm ") {
		t.Errorf("%v\n%s", err, strings.Join(r.calls, "\n"))
	}
}
