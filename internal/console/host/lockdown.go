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
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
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

var plainName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
var plainPath = regexp.MustCompile(`^/[A-Za-z0-9/_.+-]*$`)

func (e *Env) accounts() ([]account, error) {
	b, err := e.readFile("/etc/passwd", 1<<20)
	if err != nil {
		return nil, err
	}
	var out []account
	for l := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) == 7 && plainName.MatchString(f[0]) && plainPath.MatchString(f[5]) && (f[6] == "" || plainPath.MatchString(f[6])) {
			out = append(out, account{f[0], f[5], f[6]})
		}
	}
	return out, nil
}

func (a account) closed() bool {
	b := filepath.Base(a.shell)
	return b == "nologin" || b == "false"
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
	first := admin.shell != console.Program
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
	if first && !image {
		if err := e.remember(accounts, admin, setuid); err != nil {
			return fmt.Errorf("the state of this system cannot be kept, and without it there is no way back: %w", err)
		}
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
		if err := e.tryConsole(ctx, out); err != nil {
			return err
		}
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
	if first && !image {
		if err := e.emptyHome(admin.home); err != nil {
			return err
		}
	}
	if err := e.lockBoot(out); err != nil {
		return err
	}
	if image {
		return nil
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
func (e *Env) remember(accounts []account, admin account, setuid []bits) error {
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
	for _, a := range accounts {
		if a.name != AdminUser && !a.closed() && a.shell != "" {
			line("usermod --shell %s %s", a.shell, a.name)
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
	have, err := e.adminKeys()
	if err != nil {
		return err
	}
	lines := 0
	for l := range strings.SplitSeq(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			lines++
		}
	}
	found := AdminKeyLines(string(b))
	for _, k := range found {
		if len(have) < maxAdminKey && !slices.ContainsFunc(have, func(o sshkey.Key) bool { return o.Fingerprint() == k.Fingerprint() }) {
			have = append(have, k)
		}
	}
	if lines > 0 && len(have) == 0 {
		return errors.New("none of the SSH keys of osbcadmin can be used with the console (ed25519, ECDSA, or RSA from 3072 bits, without options): add one, then upgrade again")
	}
	if len(have) == 0 && !e.hasPassword() {
		return errors.New("osbcadmin has no SSH key and no password: nobody could log in to the console")
	}
	if n := lines - len(found); n > 0 {
		_, _ = fmt.Fprintf(out, "osbc-console: %d of the SSH keys of osbcadmin are left out (an old kind, too short, with options, or there twice)\n", n)
	}
	return e.writeAdminKeys(have)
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
func (e *Env) tryConsole(ctx context.Context, out io.Writer) error {
	eff, err := e.output(ctx, "sshd", "-T", "-C", "user="+AdminUser+",host=localhost,addr=127.0.0.1")
	if err != nil {
		return errors.New("the SSH service does not take the settings of the console")
	}
	have := map[string]bool{}
	for l := range strings.SplitSeq(eff, "\n") {
		have[strings.TrimSpace(l)] = true
	}
	for _, want := range []string{"allowusers " + AdminUser, "authorizedkeysfile " + sshdKeys, "authorizedkeyscommand none", "passwordauthentication no", "kbdinteractiveauthentication no",
		"disableforwarding yes", "permituserrc no", "permituserenvironment no", "pubkeyauthentication yes"} {
		if !have[want] {
			return fmt.Errorf("another file of settings of the SSH service changes %q: remove it from /etc/ssh/sshd_config.d", strings.Fields(want)[0])
		}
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
	if home != oldHome || !e.exists(home) {
		return nil
	}
	if fi, err := os.Lstat(e.path(home)); err != nil || !fi.IsDir() {
		return errors.New("the home of osbcadmin is not a folder")
	}
	if err := os.Rename(e.path(home), e.path(beforeDir+"/home")); err != nil {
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

func (e *Env) lockBoot(out io.Writer) error {
	const menu = "/boot/grub2/grub.cfg"
	b, err := e.readFile(menu, 1<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	s, ok := lockGRUB(string(b))
	if !ok {
		_, _ = fmt.Fprintln(out, "osbc-console: the boot menu is not the one of the SBC and stays as it is: whoever sits at the console can edit it")
		return nil
	}
	if s != string(b) {
		if err := e.writeFile(menu, []byte(s), 0o600, ""); err != nil {
			return err
		}
	}
	const stub = "/boot/efi/EFI/rocky/grub.cfg" // of UEFI: it finds the menu above
	if b, err := e.readFile(stub, 1<<16); err == nil && !strings.Contains(string(b), "superusers=") && strings.Contains(string(b), "configfile /boot/grub2/grub.cfg") {
		return e.writeFile(stub, []byte(superusers+string(b)), 0o644, "")
	}
	return nil
}
