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
	closedMark = "/var/lib/osbc-console/closed"
	// beganMark is written before the first right is taken away: from there on what is kept of the time before must not be written again.
	beganMark = beforeDir + "/began"
	// bootOpen says that the boot menu can be edited, and until the next start untilRestart says that programs of before may still run with their rights.
	bootOpen     = spool.BootOpenFile
	untilRestart = "/run/osbc-console/until-restart"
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

// StartLockdown closes the system through its unit, and waits for it.
func (e *Env) StartLockdown(ctx context.Context, out io.Writer) error {
	if !e.exists(applianceMark) || !e.exists("/run/systemd/system") {
		return nil
	}
	for _, a := range [][]string{{"daemon-reload"}, {"start", "osbc-console-lockdown.service"}} {
		if err := e.Run(ctx, Proc{Prog: "systemctl", Args: a, Out: out}); err != nil {
			return errors.New("the system is not closed: the journal of osbc-console-lockdown.service says why")
		}
	}
	return nil
}

// Lockdown closes the system. image is the build of an image, where nothing runs.
func (e *Env) Lockdown(ctx context.Context, image bool, out io.Writer) error {
	if !image && !e.exists(applianceMark) {
		return nil
	}
	test := e.exists(TestMarker)
	accounts, err := e.accounts()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(accounts, func(a account) bool { return a.name == AdminUser })
	if i < 0 {
		return errors.New("there is no account " + AdminUser)
	}
	admin := accounts[i]
	begun := e.exists(beganMark)
	// a new system has the console from its package, and nothing of a time before
	first := !image && (admin.shell != console.Program || !e.exists(closedMark) && e.exists(beforeDir))
	if err := os.Remove(e.path(closedMark)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{keysDir, 0o755}, {"/var/lib/osbc-console", 0o755}} {
		if err := os.MkdirAll(e.path(d.path), d.mode); err != nil { //nolint:gosec // it holds public keys, and sshd reads it as the user
			return err
		}
	}
	setuid, err := e.setuid()
	if err != nil {
		return err
	}
	shell := first && admin.shell != console.Program
	if shell && !begun {
		if err := e.remember(ctx, accounts, admin, setuid); err != nil {
			return fmt.Errorf("the state of this system cannot be kept, and without it there is no way back: %w", err)
		}
	}
	if shell && !e.exists(beforeDir+"/home") {
		if err := e.takeKeys(admin.home, out); err != nil {
			return err
		}
	}
	if err := e.SyncKeys(); err != nil {
		_, _ = fmt.Fprintln(out, "osbc-console: the keys of the users wait:", err)
	}
	put, err := e.putFiles(test)
	if err != nil {
		return err
	}
	if !image { // nothing is taken away before the console is seen to work
		if err := e.tryConsole(ctx, test, out); err != nil {
			return err
		}
	}
	if first && !begun {
		if err := e.writeFile(beganMark, nil, 0o600, ""); err != nil {
			return err
		}
	}
	if err := e.lockBoot(ctx, image, out); err != nil {
		return err
	}
	if err := e.closeAccounts(ctx, accounts, test, out); err != nil {
		return err
	}
	for _, p := range setuid {
		if err := e.dropBits(p.path); err != nil {
			return err
		}
	}
	if err := e.dropSudo(); err != nil {
		return err
	}
	if first {
		if err := e.emptyHome(admin.home); err != nil {
			return err
		}
	}
	if image {
		return e.writeFile(closedMark, nil, 0o644, "")
	}
	if e.exists("/usr/bin/cloud-init") { // it runs what the hypervisor gives it, as root
		if err := os.MkdirAll(e.path("/etc/cloud"), 0o755); err != nil { //nolint:gosec // as the package makes it
			return err
		}
		if err := e.writeFile("/etc/cloud/cloud-init.disabled", nil, 0o644, ""); err != nil {
			return err
		}
	}
	for _, p := range [][]string{
		append([]string{"restorecon", "-F", "-R", "--", keysDir, "/var/lib/osbc-console", "/home"}, put...),
		{"sysctl", "--quiet", "--load=/etc/sysctl.d/99-osbc-console.conf"},
		{"systemctl", "try-restart", "qemu-guest-agent.service"},
	} {
		if err := e.Run(ctx, Proc{Prog: p[0], Args: p[1:], Out: out}); err != nil {
			_, _ = fmt.Fprintf(out, "osbc-console: %s: %v (it holds from the next start)\n", p[0], err)
		}
	}
	if err := e.Run(ctx, Proc{Prog: "systemctl", Args: []string{"start", "osbc-console-keys.path"}, Out: out}); err != nil {
		return errors.New("the service that takes the SSH keys of the users does not start")
	}
	// sessions that are open stay; a new one gets the console
	if err := e.Run(ctx, Proc{Prog: "systemctl", Args: []string{"reload", "sshd.service"}, Out: out}); err != nil {
		return errors.New("the SSH service did not take its settings")
	}
	if first {
		if err := os.MkdirAll(filepath.Dir(e.path(untilRestart)), 0o755); err != nil { //nolint:gosec // the folder of the socket
			return err
		}
		if err := e.writeFile(untilRestart, nil, 0o644, ""); err != nil {
			return err
		}
	}
	if err := e.writeFile(closedMark, nil, 0o644, ""); err != nil {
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
func (e *Env) remember(ctx context.Context, accounts []account, admin account, setuid []bits) error {
	if err := os.RemoveAll(e.path(beforeDir)); err != nil {
		return err
	}
	if err := os.MkdirAll(e.path(beforeDir+"/sudoers.d"), 0o700); err != nil {
		return err
	}
	groups, err := e.groupsOf(AdminUser)
	if err != nil {
		return err
	}
	var s strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&s, f+"\n", a...) }
	line("#!/bin/sh\n# Puts back what the console of the SBC took away. The package osbc runs it when an upgrade is undone and the release that comes back has no console.\nset -u\nb=%s", beforeDir)
	line("rm -f %s %s", sshdDropIn, testDropIn)
	line("rm -f %s %s %s %s %s", closedMark, bootOpen, adminKeys, sshdKeys, adminMeta) // the keys are those of the home again: what is removed there stays removed
	if err := e.eachFile(func(p string, _ []byte) error { line("rm -f %s", p); return nil }); err != nil {
		return err
	}
	for _, u := range masked {
		line("rm -f %s/%s", unitDir, u)
	}
	if !e.exists("/etc/cloud/cloud-init.disabled") {
		line("rm -f /etc/cloud/cloud-init.disabled")
	}
	es, err := os.ReadDir(e.path("/etc/sudoers.d"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, d := range es {
		p := "/etc/sudoers.d/" + d.Name()
		if b, err := e.readFile(p, 1<<20); err == nil && plainPath.MatchString(p) {
			if err := e.writeFile(beforeDir+"/sudoers.d/"+d.Name(), b, 0o440, ""); err != nil {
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
	if b, err := e.readFile("/boot/grub2/grub.cfg", 1<<20); err == nil {
		if err := e.writeFile(beforeDir+"/grub.cfg", b, 0o600, ""); err != nil {
			return err
		}
		line("[ ! -f $b/grub.cfg ] || { cp $b/grub.cfg /boot/grub2/grub.cfg.osbc && mv -f /boot/grub2/grub.cfg.osbc /boot/grub2/grub.cfg; }")
	}
	i := 0
	if err := e.onESP(ctx, func(uuid, dir string) error {
		b, err := readPlain(filepath.Join(dir, espStub), 1<<16)
		if err != nil {
			return err
		}
		i++
		if err := e.writeFile(fmt.Sprintf("%s/esp-%d.cfg", beforeDir, i), b, 0o600, ""); err != nil {
			return err
		}
		line("mkdir -p /run/osbc-esp && mount -t vfat -o rw,nodev,nosuid,noexec /dev/disk/by-uuid/%s /run/osbc-esp && { cp $b/esp-%d.cfg /run/osbc-esp/%s; umount /run/osbc-esp; }", uuid, i, espStub)
		return nil
	}); err != nil {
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
	return e.writeFile(restoreScript, []byte(s.String()), 0o700, "")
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

func (e *Env) putFiles(test bool) ([]string, error) {
	var put []string
	write := func(p string, b []byte) error {
		put = append(put, p)
		if err := os.MkdirAll(filepath.Dir(e.path(p)), 0o755); err != nil { //nolint:gosec // folders of settings that everybody may read
			return err
		}
		if old, err := e.readFile(p, 1<<20); err == nil && string(old) == string(b) {
			return nil
		}
		return e.writeFile(p, b, 0o644, "")
	}
	if err := e.eachFile(write); err != nil {
		return nil, err
	}
	if test {
		if err := write(testDropIn, []byte(testSSH)); err != nil {
			return nil, err
		}
	} else if err := os.Remove(e.path(testDropIn)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, u := range masked {
		p := e.path(unitDir + "/" + u)
		if to, err := os.Readlink(p); err == nil && to == "/dev/null" {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err := os.Symlink("/dev/null", p); err != nil {
			return nil, err
		}
	}
	return put, nil
}

// tryConsole logs in the way sshd would, and reads the settings of sshd as sshd reads them.
func (e *Env) tryConsole(ctx context.Context, test bool, out io.Writer) error {
	eff, err := e.output(ctx, "sshd", "-T", "-C", "user="+AdminUser+",host=localhost,addr=127.0.0.1")
	if err != nil {
		return errors.New("the SSH service does not take the settings of the console")
	}
	if err := e.checkSSHD(eff, test); err != nil {
		return err
	}
	for _, a := range [][]string{{"daemon-reload"}, {"start", "osbc-console.socket"}} {
		if err := e.Run(ctx, Proc{Prog: "systemctl", Args: a, Out: out}); err != nil {
			return errors.New("the service of the console does not start")
		}
	}
	if err := e.Run(ctx, Proc{Prog: "osbc-console", Args: []string{"-c", console.Program + " " + console.ArgInstaller}, User: AdminUser, Out: out,
		Env: []string{"SSH_CONNECTION=127.0.0.1 0 127.0.0.1 22", "SSH_ORIGINAL_COMMAND=show version"}}); err != nil {
		return errors.New("the console does not answer: nothing was taken away")
	}
	return nil
}

// checkSSHD reads what the SSH service makes of all its files. Another file must not open what ours closes, and a block for some users or addresses is not in that answer.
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

func (e *Env) closeAccounts(ctx context.Context, accounts []account, test bool, out io.Writer) error {
	mod := func(args ...string) error {
		if err := e.Run(ctx, Proc{Prog: "usermod", Args: args, Out: out}); err != nil {
			return fmt.Errorf("the account %s cannot be changed", args[len(args)-1])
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
func (e *Env) lockBoot(ctx context.Context, image bool, out io.Writer) error {
	const menu = "/boot/grub2/grub.cfg"
	b, err := e.readFile(menu, 1<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s, ok := lockGRUB(string(b))
	if !ok && image {
		return errors.New("the boot menu of the image is not the one the lockdown knows")
	}
	if !ok {
		_, _ = fmt.Fprintln(out, "osbc-console: THE BOOT MENU IS NOT THE ONE OF THE SBC and stays as it is: whoever sits at the machine can change it and become root")
		return e.writeFile(bootOpen, nil, 0o644, "")
	}
	if s != string(b) {
		if err := e.writeFile(menu, []byte(s), 0o600, ""); err != nil {
			return err
		}
	}
	// the image has a copy in its own tree
	if b, err := e.readFile("/boot/efi/"+espStub, 1<<16); err == nil {
		if s, ok := lockStub(string(b)); ok && s != string(b) {
			if err := e.writeFile("/boot/efi/"+espStub, []byte(s), 0o644, ""); err != nil {
				return err
			}
		}
	}
	if image {
		return nil
	}
	if err := e.onESP(ctx, func(_, dir string) error {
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
	}); err != nil {
		return err
	}
	if err := os.Remove(e.path(bootOpen)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

var fatID = regexp.MustCompile(`^[0-9A-F]{4}-[0-9A-F]{4}$`)

// onESP mounts the EFI partition of the disk the system runs from, on a machine that started with UEFI, and gives its folder to f. Whatever goes wrong is an error: a start file
// that nobody looked at leaves an open command line.
func (e *Env) onESP(ctx context.Context, f func(uuid, dir string) error) error {
	if !e.exists("/sys/firmware/efi") {
		return nil
	}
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
