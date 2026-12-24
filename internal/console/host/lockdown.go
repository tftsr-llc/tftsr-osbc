// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
)

// The lockdown (docs/CONSOLE.md, "What closes the system"): the console is the only thing a login gives, and nobody becomes root. The image is made with it, and osbc-settle
// repeats it after every installation and upgrade, so that an SBC of an older release is closed as well. What was there before is kept, with a script that puts it back: an
// upgrade that fails goes back to a release that has no console, and its operator must still be able to log in.

//go:embed all:lockdown
var lockdownFiles embed.FS

const (
	applianceMark = "/etc/osbc-appliance-kernel" // written by the build of the appliance: other places the package is installed in have no login at all
	beforeDir     = "/var/lib/osbc-console/before"
	restoreScript = beforeDir + "/restore"
	sshdDropIn    = "/etc/ssh/sshd_config.d/00-osbc-console.conf"
	testDropIn    = "/etc/ssh/sshd_config.d/00-a-osbc-test-image.conf" // read before all others
	oldHome       = "/home/" + AdminUser
	unitDir       = "/etc/systemd/system"

	// closedMark is written when the lockdown has come to its end. Until then it is done again, whatever the account says: half a lockdown leaves ways in.
	closedMark = spool.ClosedFile
	// beganMark is written before the first right is taken away: from there on what is kept of the time before must not be written again.
	beganMark = beforeDir + "/began"
	// bootOpen says that the boot menu can be edited, and until the next start untilRestart says that programs of before may still run with their rights.
	bootOpen     = spool.BootOpenFile
	untilRestart = spool.RestartFile
	// failedWhy is the reason why the last lockdown stopped, for whoever started it.
	failedWhy = spool.LockdownFailedFile
)

// masked are units that open a shell or end the SBC without a command.
var masked = []string{"debug-shell.service", "ctrl-alt-del.target"}

// keepSetuid are the two programs that keep their bit: the check of a password for a service without rights, and the start of a service by the message bus. Neither runs
// anything the caller names.
var keepSetuid = []string{"unix_chkpwd", "dbus-daemon-launch-helper"}

const testSSH = `# This is a TEST IMAGE: root may log in with the keys of osbcadmin. It must never carry real calls.
AllowUsers root
PermitRootLogin prohibit-password
Match User root
    AuthorizedKeysFile /etc/osbc-console/osbcadmin.keys
`

type account struct{ name, home, shell string }

var plainName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$`)
var plainPath = regexp.MustCompile(`^/[A-Za-z0-9/_.+-]*$`)

func (e *Env) accounts() ([]account, error) {
	b, err := e.readFile("/etc/passwd", 1<<20)
	if err != nil {
		return nil, err
	}
	var out []account
	for l := range strings.SplitSeq(string(b), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		f := strings.Split(l, ":")
		if len(f) != 7 || !plainName.MatchString(f[0]) || !plainPath.MatchString("/"+f[5]) || f[6] != "" && !plainPath.MatchString(f[6]) {
			return nil, fmt.Errorf("the account %q cannot be closed: remove it, or give it a plain name, home and shell", console.CleanLine(f[0], 64))
		}
		out = append(out, account{f[0], f[5], f[6]})
	}
	return out, nil
}

func (a account) closed() bool {
	return slices.Contains([]string{"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false"}, a.shell)
}

// groupsOf are the groups the account is a member of, besides its own.
func (e *Env) groupsOf(name string) ([]string, error) {
	b, err := e.readFile("/etc/group", 1<<20)
	if err != nil {
		return nil, err
	}
	var out []string
	for l := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) == 4 && plainName.MatchString(f[0]) && slices.Contains(strings.Split(f[3], ","), name) {
			out = append(out, f[0])
		}
	}
	return out, nil
}

// StartLockdown closes the system through its unit, and waits for it. Its error is what the page Upgrade shows: nobody can read the journal there.
func (e *Env) StartLockdown(ctx context.Context, out io.Writer) error {
	if !e.exists(applianceMark) || !e.exists("/run/systemd/system") {
		return nil
	}
	if err := os.Remove(e.path(failedWhy)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, a := range [][]string{{"daemon-reload"}, {"start", "osbc-console-lockdown.service"}} {
		if err := e.Run(ctx, Proc{Prog: "systemctl", Args: a, Out: out}); err != nil {
			why := "its service did not start, or did not come to its end"
			if b, err := e.readFile(failedWhy, 8<<10); err == nil && len(b) > 0 {
				why = console.CleanLine(strings.TrimSpace(string(b)), 1000)
			}
			if !e.exists(closedMark) {
				return errors.New("the system is not closed: " + why)
			}
			_, _ = fmt.Fprintln(out, "osbc-console: the system was closed before and stays so, but was not checked:", why)
			return e.writeTrouble([]string{why})
		}
	}
	return nil
}

func (e *Env) writeTrouble(l []string) error {
	if len(l) == 0 {
		if err := os.Remove(e.path(spool.TroubleFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return e.writeFile(spool.TroubleFile, []byte(strings.Join(l, "\n")+"\n"), 0o644, "")
}

// Lockdown closes the system. image is the build of an image, where nothing runs.
func (e *Env) Lockdown(ctx context.Context, image bool, out io.Writer) error {
	if image {
		return (&lockdown{Env: e, out: out}).run(ctx, true)
	}
	if !e.exists(applianceMark) {
		return nil
	}
	l := &lockdown{Env: e, out: out}
	if err := l.run(ctx, false); err != nil {
		if werr := os.MkdirAll(filepath.Dir(e.path(failedWhy)), 0o755); werr == nil { //nolint:gosec // the folder of the socket
			_ = e.writeFile(failedWhy, []byte(console.CleanLine(err.Error(), 1000)+"\n"), 0o600, "")
		}
		return err
	}
	if err := e.writeTrouble(l.trouble); err != nil {
		_, _ = fmt.Fprintln(out, "osbc-console: what could not be checked is not noted:", err)
	}
	return nil
}

// lockdown is one run of it. The first one stops at the first failure, and the upgrade is undone. On a system that is closed already nothing is gained by that: the release that
// comes back runs it too, and a failure that lasts would leave the node on neither. There it does what it can, and tells the rest (an alarm, and show status).
type lockdown struct {
	*Env
	out     io.Writer
	closed  bool
	trouble []string
}

func (l *lockdown) tell(err error) {
	s := console.CleanLine(err.Error(), 500)
	l.trouble = append(l.trouble, s)
	_, _ = fmt.Fprintln(l.out, "osbc-console: this part of the system could not be checked or closed:", s)
}

// check gives an error back when it ends the run.
func (l *lockdown) check(err error) error {
	if err != nil && l.closed {
		l.tell(err)
		return nil
	}
	return err
}

func (l *lockdown) run(ctx context.Context, image bool) error {
	out := l.out
	test := l.exists(TestMarker)
	mark := !image && l.exists(closedMark)
	accounts, err := l.accounts()
	i := slices.IndexFunc(accounts, func(a account) bool { return a.name == AdminUser })
	if err == nil && i < 0 {
		err = errors.New("there is no account " + AdminUser)
	}
	admin := account{AdminUser, oldHome, console.Program}
	if err == nil {
		admin = accounts[i]
	}
	l.closed = mark && admin.shell == console.Program
	if err := l.check(err); err != nil {
		return err
	}
	begun := l.exists(beganMark)
	// a new system has the console from its package, and nothing of a time before
	first := !image && !l.closed && (admin.shell != console.Program || l.exists(beforeDir))
	if !l.closed {
		if err := os.Remove(l.path(closedMark)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, d := range []string{keysDir, "/var/lib/osbc-console"} {
		if err := l.check(os.MkdirAll(l.path(d), 0o755)); err != nil { //nolint:gosec // it holds public keys, and sshd reads it as the user
			return err
		}
	}
	setuid, err := l.setuid()
	if err := l.check(err); err != nil {
		return err
	}
	shell := first && admin.shell != console.Program
	if shell && !begun {
		if err := l.remember(ctx, accounts, admin, setuid); err != nil {
			return fmt.Errorf("the state of this system cannot be kept, and without it there is no way back: %w", err)
		}
	}
	if shell && !l.exists(beforeDir+"/home") {
		if err := l.takeKeys(admin.home, out); err != nil {
			return err
		}
	}
	if err := l.SyncKeys(); err != nil {
		_, _ = fmt.Fprintln(out, "osbc-console: the keys of the users wait:", err)
	}
	if err := l.nameProduct(); err != nil {
		return err
	}
	put, err := l.putFiles(test)
	if err != nil {
		return err
	}
	sshOK := true
	if !image { // nothing is taken away before the console is seen to work
		err := l.trySSH(ctx, test)
		sshOK = err == nil
		if err := l.check(err); err != nil {
			return err
		}
		if err := l.check(l.tryConsole(ctx)); err != nil {
			return err
		}
	}
	if first && !begun {
		if err := l.writeFile(beganMark, nil, 0o600, ""); err != nil {
			return err
		}
	}
	if err := l.lockBoot(ctx, image); err != nil {
		return err
	}
	if err := l.closeAccounts(ctx, accounts, test); err != nil {
		return err
	}
	for _, p := range setuid {
		if err := l.check(l.dropBits(p.path)); err != nil {
			return err
		}
	}
	if err := l.check(l.dropSudo()); err != nil {
		return err
	}
	if first {
		if err := l.emptyHome(admin.home); err != nil {
			return err
		}
	}
	if image {
		return l.writeFile(closedMark, nil, 0o644, "")
	}
	if err := l.check(l.stopCloudInit()); err != nil {
		return err
	}
	for _, p := range [][]string{
		append([]string{"restorecon", "-F", "-R", "--", keysDir, "/var/lib/osbc-console", "/home"}, put...),
		{"sysctl", "--quiet", "--load=/etc/sysctl.d/99-osbc-console.conf"},
		{"systemctl", "try-restart", "qemu-guest-agent.service"},
	} {
		if err := l.Run(ctx, Proc{Prog: p[0], Args: p[1:], Out: out}); err != nil {
			_, _ = fmt.Fprintf(out, "osbc-console: %s: %v (it holds from the next start)\n", p[0], err)
		}
	}
	if err := l.Run(ctx, Proc{Prog: "systemctl", Args: []string{"start", "osbc-console-keys.path"}, Out: out}); err != nil {
		if err := l.check(errors.New("the service that takes the SSH keys of the users does not start")); err != nil {
			return err
		}
	}
	// sessions that are open stay; a new one gets the console. Settings that are wrong are not loaded: the service goes on with those it has
	if sshOK {
		if err := l.Run(ctx, Proc{Prog: "systemctl", Args: []string{"reload", "sshd.service"}, Out: out}); err != nil {
			if err := l.check(errors.New("the SSH service did not take its settings")); err != nil {
				return err
			}
		}
	}
	if first {
		if err := os.MkdirAll(filepath.Dir(l.path(untilRestart)), 0o755); err != nil { //nolint:gosec // the folder of the socket
			return err
		}
		if err := l.writeFile(untilRestart, nil, 0o644, ""); err != nil {
			return err
		}
	}
	if err := l.check(l.writeFile(closedMark, nil, 0o644, "")); err != nil {
		return err
	}
	if first {
		_, _ = fmt.Fprintln(out, "osbc-console: this system is closed now: osbcadmin has the console of the SBC and no shell, and nobody is root. Sessions that are open end with the next restart.")
	}
	if test {
		_, _ = fmt.Fprintln(out, "osbc-console: THIS IS A TEST IMAGE: root can log in. It must never carry real calls.")
	}
	return nil
}

// stopCloudInit: it runs what the hypervisor gives it, as root.
func (e *Env) stopCloudInit() error {
	if !e.exists("/usr/bin/cloud-init") {
		return nil
	}
	if err := os.MkdirAll(e.path("/etc/cloud"), 0o755); err != nil { //nolint:gosec // as the package makes it
		return err
	}
	return e.writeFile("/etc/cloud/cloud-init.disabled", nil, 0o644, "")
}

type bits struct {
	path string
	mode os.FileMode
}

// setuid is every program with a right of its owner or its group.
func (e *Env) setuid() ([]bits, error) {
	var out []bits
	err := filepath.WalkDir(e.path("/usr"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !d.Type().IsRegular() || slices.Contains(keepSetuid, d.Name()) {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			rel, err := filepath.Rel(e.Root, p)
			if err != nil {
				return err
			}
			out = append(out, bits{"/" + rel, fi.Mode()})
		}
		return nil
	})
	return out, err
}

func octal(m os.FileMode) uint32 {
	o := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		o |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		o |= 0o2000
	}
	return o
}

func (e *Env) dropBits(path string) error {
	f, err := os.OpenFile(e.path(path), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	return f.Chmod(fi.Mode().Perm())
}

// remember keeps what the lockdown changes, and writes the script that puts it back. The script is a text of its own because the package that made it is gone when it is needed.
func (l *lockdown) remember(ctx context.Context, accounts []account, admin account, setuid []bits) error {
	if err := os.RemoveAll(l.path(beforeDir)); err != nil {
		return err
	}
	if err := os.MkdirAll(l.path(beforeDir+"/sudoers.d"), 0o700); err != nil {
		return err
	}
	groups, err := l.groupsOf(AdminUser)
	if err != nil {
		return err
	}
	var s strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&s, f+"\n", a...) }
	line("#!/bin/sh\n# Puts back what the console of the SBC took away. The package osbc runs it when an upgrade is undone and the release that comes back has no console.\nset -u\nb=%s", beforeDir)
	line("rm -f %s %s", sshdDropIn, testDropIn)
	line("rm -f %s %s %s %s %s", closedMark, bootOpen, adminKeys, sshdKeys, adminMeta) // the keys are those of the home again: what is removed there stays removed
	if err := l.eachFile(func(p string, _ []byte) error { line("rm -f %s", p); return nil }); err != nil {
		return err
	}
	for _, u := range masked {
		line("rm -f %s/%s", unitDir, u)
	}
	if !l.exists("/etc/cloud/cloud-init.disabled") {
		line("rm -f /etc/cloud/cloud-init.disabled")
	}
	es, err := os.ReadDir(l.path("/etc/sudoers.d"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, d := range es {
		p := "/etc/sudoers.d/" + d.Name()
		if b, err := l.readFile(p, 1<<20); err == nil && plainPath.MatchString(p) {
			if err := l.writeFile(beforeDir+"/sudoers.d/"+d.Name(), b, 0o440, ""); err != nil {
				return err
			}
			line("cp -p $b/sudoers.d/%s /etc/sudoers.d/", d.Name())
		}
	}
	for _, m := range setuid {
		if plainPath.MatchString(m.path) {
			line("chmod %04o %s", octal(m.mode), m.path)
		}
	}
	if b, err := l.readFile("/boot/grub2/grub.cfg", 1<<20); err == nil {
		if err := l.writeFile(beforeDir+"/grub.cfg", b, 0o600, ""); err != nil {
			return err
		}
		line("[ ! -f $b/grub.cfg ] || { cp $b/grub.cfg /boot/grub2/grub.cfg.osbc && mv -f /boot/grub2/grub.cfg.osbc /boot/grub2/grub.cfg; }")
	}
	i := 0
	if err := l.unlessBIOS(l.onESP(ctx, func(uuid, dir string) error {
		b, err := readPlain(filepath.Join(dir, espStub), 1<<16)
		if err != nil {
			return err
		}
		i++
		if err := l.writeFile(fmt.Sprintf("%s/esp-%d.cfg", beforeDir, i), b, 0o600, ""); err != nil {
			return err
		}
		line("mkdir -p /run/osbc-esp && mount -t vfat -o rw,nodev,nosuid,noexec /dev/disk/by-uuid/%s /run/osbc-esp && { cp $b/esp-%d.cfg /run/osbc-esp/%s; umount /run/osbc-esp; }", uuid, i, espStub)
		return nil
	}), false); err != nil {
		return err
	}
	for _, a := range accounts {
		if a.name != AdminUser && !a.closed() && a.shell != "" {
			line("usermod --shell %s '%s'", a.shell, a.name)
		}
	}
	line("if [ -d $b/home ]; then rmdir %s; mv $b/home %s; fi", admin.home, admin.home)
	line("usermod --shell %s --groups '%s' %s", admin.shell, strings.Join(groups, ","), AdminUser)
	line("restorecon -R /etc/sudoers.d /etc/ssh %s 2>/dev/null", admin.home)
	line("systemctl daemon-reload\nenv -u SYSTEMD_OFFLINE systemctl reload sshd.service\nmv $b $b.used.$$")
	return l.writeFile(restoreScript, []byte(s.String()), 0o700, "")
}

// takeKeys takes the SSH keys that osbcadmin had into the file of the console. A key with options is refused, as everywhere: they could be a limit that the console does not keep.
func (e *Env) takeKeys(home string, out io.Writer) error {
	b, err := e.readFile(home+"/.ssh/authorized_keys", 1<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the SSH keys of osbcadmin cannot be read: %w", err)
	}
	lines := 0
	for l := range strings.SplitSeq(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			lines++
		}
	}
	// the home is what counted until now: a key that only the console knows is from before an upgrade that was undone, and may have been removed since
	have := AdminKeyLines(string(b))
	if lines > 0 && len(have) == 0 {
		return errors.New("none of the SSH keys of osbcadmin can be used with the console (ed25519, ECDSA, or RSA from 3072 bits, without options): add one, then upgrade again")
	}
	if len(have) == 0 && !e.hasPassword() {
		return errors.New("osbcadmin has no SSH key and no password: nobody could log in to the console")
	}
	if n := lines - len(have); n > 0 {
		_, _ = fmt.Fprintf(out, "osbc-console: %d of the SSH keys of osbcadmin are left out (an old kind, too short, with options, or there twice)\n", n)
	}
	return e.setAdminKeys("an upgrade, from the home of osbcadmin", have)
}

// hasPassword says whether osbcadmin can log in at the local console.
func (e *Env) hasPassword() bool {
	b, err := e.readFile("/etc/shadow", 1<<20)
	if err != nil {
		return false
	}
	for l := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) > 2 && f[0] == AdminUser {
			return strings.HasPrefix(f[1], "$")
		}
	}
	return false
}

func (e *Env) eachFile(do func(path string, b []byte) error) error {
	return fs.WalkDir(lockdownFiles, "lockdown", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := lockdownFiles.ReadFile(p)
		if err != nil {
			return err
		}
		return do(strings.TrimPrefix(p, "lockdown"), b)
	})
}

func (l *lockdown) putFiles(test bool) ([]string, error) {
	var put []string
	try := func(p string, b []byte) error {
		if err := os.MkdirAll(filepath.Dir(l.path(p)), 0o755); err != nil { //nolint:gosec // folders of settings that everybody may read
			return err
		}
		if old, err := l.readFile(p, 1<<20); err == nil && string(old) == string(b) {
			return nil
		}
		return l.writeFile(p, b, 0o644, "")
	}
	write := func(p string, b []byte) error {
		put = append(put, p)
		if err := try(p, b); err != nil {
			return l.check(fmt.Errorf("the file %s cannot be written: %w", p, err))
		}
		return nil
	}
	if err := l.eachFile(write); err != nil {
		return nil, err
	}
	if test {
		if err := write(testDropIn, []byte(testSSH)); err != nil {
			return nil, err
		}
	} else if err := os.Remove(l.path(testDropIn)); err != nil && !errors.Is(err, os.ErrNotExist) {
		if err := l.check(err); err != nil {
			return nil, err
		}
	}
	for _, u := range masked {
		if err := l.mask(l.path(unitDir + "/" + u)); err != nil {
			if err := l.check(fmt.Errorf("%s cannot be switched off: %w", u, err)); err != nil {
				return nil, err
			}
		}
	}
	return put, nil
}

func (e *Env) mask(p string) error {
	if to, err := os.Readlink(p); err == nil && to == "/dev/null" {
		return nil
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink("/dev/null", p)
}

// nameProduct takes the name and the kernel of the operating system off the screen above the login. One that has the address of the web interface stays.
func (l *lockdown) nameProduct() error {
	for p, put := range map[string]func(string) error{"/etc/issue": l.putIssue, "/etc/issue.net": func(s string) error { return l.writeFile("/etc/issue.net", []byte(s), 0o644, "") }} {
		b, err := readPlain(l.path(p), 64<<10)
		if errors.Is(err, os.ErrNotExist) || err == nil && strings.Contains(string(b), installer.Product) {
			continue
		}
		if err := l.check(put("\n" + installer.Product + "\n")); err != nil {
			return err
		}
	}
	return nil
}

// trySSH reads the settings of sshd as sshd reads them.
func (l *lockdown) trySSH(ctx context.Context, test bool) error {
	eff, err := l.output(ctx, "sshd", "-T", "-C", "user="+AdminUser+",host=localhost,addr=127.0.0.1")
	if err != nil {
		return errors.New("the SSH service does not take the settings of the console")
	}
	return l.checkSSHD(eff, test)
}

// tryConsole logs in the way sshd would.
func (l *lockdown) tryConsole(ctx context.Context) error {
	for _, a := range [][]string{{"daemon-reload"}, {"start", "osbc-console.socket"}} {
		if err := l.Run(ctx, Proc{Prog: "systemctl", Args: a, Out: l.out}); err != nil {
			return errors.New("the service of the console does not start")
		}
	}
	form := console.ArgCheck // without a key only the screen is left, and that cannot be tried from here
	if k, err := l.adminKeys(); err == nil && len(k) > 0 {
		form = console.ArgInstaller + " " + k[0].Fingerprint()
	}
	if err := l.Run(ctx, Proc{Prog: "osbc-console", Args: []string{"-c", console.Program + " " + form}, User: AdminUser, Out: l.out,
		Env: []string{"SSH_CONNECTION=127.0.0.1 0 127.0.0.1 22", "SSH_ORIGINAL_COMMAND=show version"}}); err != nil {
		return errors.New("the console does not answer")
	}
	return nil
}

// checkSSHD reads what the SSH service makes of all its files. Another file must not open what ours closes, nor keep osbcadmin out: without a password only a
// new installation would be left. A block for some users or addresses is not in that answer.
func (e *Env) checkSSHD(eff string, test bool) error {
	have := map[string][]string{}
	for l := range strings.SplitSeq(eff, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		have[k] = append(have[k], v)
	}
	want := map[string][]string{
		"allowusers": {AdminUser}, "authorizedkeysfile": {sshdKeys}, "authorizedkeyscommand": {"none"}, "authorizedprincipalsfile": {"none"}, "authorizedprincipalscommand": {"none"}, "trustedusercakeys": {"none"},
		"passwordauthentication": {"no"}, "kbdinteractiveauthentication": {"no"}, "hostbasedauthentication": {"no"}, "gssapiauthentication": {"no"}, "kerberosauthentication": {"no"}, "pubkeyauthentication": {"yes"},
		"disableforwarding": {"yes"}, "permituserrc": {"no"}, "permituserenvironment": {"no"}, "permitrootlogin": {"no"},
		"allowgroups": nil, "denyusers": nil, "denygroups": nil, "authenticationmethods": {"any"}, "forcecommand": {"none"}, "chrootdirectory": {"none"},
	}
	if test {
		want["allowusers"], want["permitrootlogin"] = []string{"root", AdminUser}, []string{"without-password"}
	}
	for k, w := range want {
		got := have[k]
		if len(got) == 0 && (k == "kerberosauthentication" || k == "gssapiauthentication") {
			continue // this SSH service is built without it
		}
		slices.Sort(got)
		slices.Sort(w)
		if !slices.Equal(got, w) {
			return fmt.Errorf("another file of settings of the SSH service changes %q: remove it from /etc/ssh/sshd_config.d", k)
		}
	}
	if n := have["maxsessions"]; len(n) != 1 || len(n[0]) > 9 || strings.Trim(n[0], "0") == "" || strings.Trim(n[0], "0123456789") != "" {
		return errors.New(`another file of settings of the SSH service changes "maxsessions": remove it from /etc/ssh/sshd_config.d`)
	}
	files, err := filepath.Glob(filepath.Join(e.path("/etc/ssh/sshd_config.d"), "*.conf"))
	if err != nil {
		return err
	}
	for _, p := range append(files, e.path("/etc/ssh/sshd_config")) {
		if p == e.path(testDropIn) && test {
			continue
		}
		b, err := readPlain(p, 1<<20)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("the settings of the SSH service in %s cannot be read: %w", filepath.Base(p), err)
		}
		for l := range strings.SplitSeq(string(b), "\n") {
			f := strings.FieldsFunc(l, func(r rune) bool { return strings.ContainsRune(" \t\r\f\"=", r) })
			if len(f) == 0 {
				continue
			}
			switch strings.ToLower(f[0]) {
			case "match":
				return fmt.Errorf("the settings of the SSH service in %s have a Match block, which can open what the console closes: remove it", filepath.Base(p))
			case "include":
				for _, i := range f[1:] {
					if i != "/etc/ssh/sshd_config.d/*.conf" && filepath.Clean(i) != "/etc/crypto-policies/back-ends/opensshserver.config" {
						return fmt.Errorf("the settings of the SSH service in %s take in %s: remove that line", filepath.Base(p), console.CleanLine(i, 100))
					}
				}
			}
		}
	}
	return nil
}

func (l *lockdown) closeAccounts(ctx context.Context, accounts []account, test bool) error {
	mod := func(args ...string) error {
		if err := l.Run(ctx, Proc{Prog: "usermod", Args: args, Out: l.out}); err != nil {
			return l.check(fmt.Errorf("the account %s cannot be changed", args[len(args)-1]))
		}
		return nil
	}
	for _, a := range accounts {
		var err error
		switch {
		case a.name == AdminUser:
			err = mod("--shell", console.Program, "--groups", "", AdminUser)
		case a.name == "root" && test:
			err = mod("--shell", "/bin/bash", "--lock", "root")
		case !a.closed():
			err = mod("--shell", "/usr/sbin/nologin", "--lock", a.name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// dropSudo takes the rules away: the program has lost its right too.
func (e *Env) dropSudo() error {
	es, err := os.ReadDir(e.path("/etc/sudoers.d"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, d := range es {
		if err := os.RemoveAll(filepath.Join(e.path("/etc/sudoers.d"), d.Name())); err != nil {
			return err
		}
	}
	return nil
}

// emptyHome puts an empty folder of root in the place of the home of osbcadmin: what lies in it (a key file, a unit of the user, a profile) counts for nothing any more.
func (e *Env) emptyHome(home string) error {
	if home != oldHome {
		return nil
	}
	if !e.exists(home) {
		if !e.exists(beforeDir + "/home") {
			return nil
		}
		return os.Mkdir(e.path(home), 0o755) //nolint:gosec // empty, and root's
	}
	if fi, err := os.Lstat(e.path(home)); err != nil || !fi.IsDir() {
		return errors.New("the home of osbcadmin is not a folder")
	}
	if e.exists(beforeDir + "/home") { // a lockdown that did not come to its end had done it, and what is here now came later
		if err := os.RemoveAll(e.path(home)); err != nil {
			return err
		}
	} else if err := os.Rename(e.path(home), e.path(beforeDir+"/home")); err != nil {
		return fmt.Errorf("the home of osbcadmin cannot be put aside: %w", err)
	}
	_ = os.Remove(e.path("/var/lib/systemd/linger/" + AdminUser))
	return os.Mkdir(e.path(home), 0o755) //nolint:gosec // empty, and root's
}

const (
	superusers = "set superusers=\"nobody\"\n" // no password is set for the name, so there is nothing anybody could type
	bootArgs   = " rd.shell=0 rd.emergency=reboot panic=30"
)

var (
	menuRe   = regexp.MustCompile(`(?m)^(menuentry '[^'\n]*')( \{)$`)
	kernelRe = regexp.MustCompile(`(?m)^([ \t]*linux /boot/vmlinuz-[^\n]*)$`)
)

// lockGRUB changes the boot menu so that nobody can edit an entry or open its command line, while the entry starts without a password.
func lockGRUB(cfg string) (string, bool) {
	if strings.Contains(cfg, "superusers=") {
		return cfg, true
	}
	if len(menuRe.FindAllString(cfg, -1)) != strings.Count(cfg, "menuentry ") || len(kernelRe.FindAllString(cfg, -1)) == 0 || strings.Contains(cfg, "submenu") {
		return cfg, false
	}
	cfg = menuRe.ReplaceAllString(cfg, "$1 --unrestricted$2")
	return superusers + kernelRe.ReplaceAllString(cfg, "${1}"+bootArgs), true
}

const espStub = "EFI/rocky/grub.cfg" // what the boot loader of UEFI reads first: it finds the menu on the root file system

func lockStub(b string) (string, bool) {
	if strings.Contains(b, "superusers=") {
		return b, true
	}
	return superusers + b, strings.Contains(b, "configfile /boot/grub2/grub.cfg")
}

// lockBoot closes the command line and the editor of the boot loader. On UEFI there are two files of settings, and Esc in the menu goes back to the first one.
func (l *lockdown) lockBoot(ctx context.Context, image bool) error {
	known, err := l.lockMenu(image)
	if err := l.check(err); err != nil {
		return err
	}
	if image {
		return nil
	}
	if err := l.unlessBIOS(l.onESP(ctx, func(_, dir string) error {
		b, err := readPlain(filepath.Join(dir, espStub), 1<<16)
		if err != nil {
			return err
		}
		s, ok := lockStub(string(b))
		if !ok {
			return errors.New("it is not the one of the SBC")
		}
		if s == string(b) {
			return nil
		}
		return writeSynced(filepath.Join(dir, espStub), []byte(s))
	}), true); err != nil {
		return err
	}
	if known {
		if err := os.Remove(l.path(bootOpen)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return l.check(err)
		}
	}
	return nil
}

// lockMenu closes the menu, and says whether it is the one of the SBC.
func (l *lockdown) lockMenu(image bool) (bool, error) {
	const menu = "/boot/grub2/grub.cfg"
	b, err := l.readFile(menu, 1<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("the boot menu cannot be read: %w", err)
	}
	s, ok := lockGRUB(string(b))
	if !ok && image {
		return false, errors.New("the boot menu of the image is not the one the lockdown knows")
	}
	if !ok {
		_, _ = fmt.Fprintln(l.out, "osbc-console: THE BOOT MENU IS NOT THE ONE OF THE SBC and stays as it is: whoever sits at the machine can change it and become root")
		return false, l.writeFile(bootOpen, nil, 0o644, "")
	}
	if s != string(b) {
		if err := l.writeFile(menu, []byte(s), 0o600, ""); err != nil {
			return false, fmt.Errorf("the boot menu cannot be closed: %w", err)
		}
	}
	// the image has a copy of the start file in its own tree
	if b, err := l.readFile("/boot/efi/"+espStub, 1<<16); err == nil {
		if s, ok := lockStub(string(b)); ok && s != string(b) {
			if err := l.writeFile("/boot/efi/"+espStub, []byte(s), 0o644, ""); err != nil {
				return false, err
			}
		}
	}
	return true, nil
}

// unlessBIOS takes a failure at the EFI partition for one of the run only on a machine that started with UEFI. Another one does not use the file, but may be switched to UEFI:
// there it is told.
func (l *lockdown) unlessBIOS(err error, tell bool) error {
	switch {
	case err == nil:
		return nil
	case l.exists(efiMark):
		return l.check(err)
	case tell:
		l.tell(err)
	}
	return nil
}

const efiMark = "/sys/firmware/efi" // the machine started with UEFI

var fatID = regexp.MustCompile(`^[0-9A-F]{4}-[0-9A-F]{4}$`)

// onESP mounts the EFI partition of the disk the system runs from and gives its folder to f, however the machine was started: it can be switched to UEFI the next time. Whatever
// goes wrong is an error: a start file that nobody looked at leaves an open command line.
func (e *Env) onESP(ctx context.Context, f func(uuid, dir string) error) error {
	fail := func(err error) error {
		return fmt.Errorf("the start file on the EFI partition cannot be closed: %w", err)
	}
	l, err := e.disks(ctx)
	if err != nil {
		return fail(err)
	}
	var esp []blockDev
	for _, d := range l {
		all := d.all()
		if !slices.ContainsFunc(all, func(b blockDev) bool { return slices.Contains(b.Mounts, "/") }) {
			continue
		}
		for _, b := range all {
			if b.FSType == "vfat" && b.Label == espLabel && fatID.MatchString(b.UUID) && strings.HasPrefix(b.Path, "/dev/") && filepath.Clean(b.Path) == b.Path {
				esp = append(esp, b)
			}
		}
	}
	if len(esp) == 0 && !e.exists(efiMark) {
		return nil
	}
	if len(esp) == 0 {
		return fail(errors.New("there is no partition " + espLabel + " on the disk of the system"))
	}
	for _, b := range esp {
		if err := e.mounted(ctx, b.Path, "vfat", "rw,nodev,nosuid,noexec", espDir, func(dir string) error { return f(b.UUID, dir) }); err != nil {
			return fail(err)
		}
	}
	return nil
}

// writeSynced puts a file of a FAT file system in place, and gives it to the disk before the name changes.
func writeSynced(path string, b []byte) error {
	try := path + ".new"
	f, err := os.OpenFile(try, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // on the EFI partition
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(try)
		return err
	}
	return os.Rename(try, path)
}
