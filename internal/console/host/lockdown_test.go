// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
)

const goodSSHD = "allowusers osbcadmin\nauthorizedkeysfile /etc/osbc-console/authorized_keys\nauthorizedkeyscommand none\npasswordauthentication no\nkbdinteractiveauthentication no\ndisableforwarding yes\npermituserrc no\npermituserenvironment no\npubkeyauthentication yes\n"

const oldGRUB = `# Installed as /boot/grub2/grub.cfg
set default=0
set timeout=2
search --no-floppy --label osbc-root --set=root
menuentry 'OSBC appliance' {
    linux /boot/vmlinuz-5.14 root=LABEL=osbc-root rw console=tty0
    initrd /boot/initramfs-5.14.img
}
`

// oldHost is an SBC of a release without the console.
func oldHost(t *testing.T) (m *machine, key string) {
	t.Helper()
	m = newMachine(t)
	key, _ = sshKeyOf(t)
	m.put(t, applianceMark, "5.14\n")
	m.put(t, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nsync:x:5:0:sync:/sbin:/bin/sync\nosbc:x:250:250::/var/lib/osbc:/usr/sbin/nologin\nosbcadmin:x:1000:1000:OSBC administrator:/home/osbcadmin:/bin/bash\nhelper:x:1001:1001::/home/helper:/bin/zsh\n")
	m.put(t, "/etc/group", "root:x:0:\nwheel:x:10:osbcadmin,helper\nosbcadmin:x:1000:\n")
	m.put(t, "/etc/sudoers.d/90-osbcadmin", "osbcadmin ALL=(ALL) NOPASSWD:ALL\n")
	m.put(t, "/home/osbcadmin/.ssh/authorized_keys", "# mine\n"+key+" me@home\ncommand=\"/bin/sh\" "+key+"\nssh-dss AAAA\n")
	m.put(t, "/home/osbcadmin/.config/systemd/user/default.target.wants/x.service", "[Service]\nExecStart=/bin/sh\n")
	m.put(t, "/boot/grub2/grub.cfg", oldGRUB)
	m.put(t, "/boot/efi/EFI/rocky/grub.cfg", "search --fs-uuid 1 --set=root\nconfigfile /boot/grub2/grub.cfg\n")
	m.put(t, "/usr/bin/cloud-init", "")
	for p, mode := range map[string]os.FileMode{"/usr/bin/sudo": 0o111 | os.ModeSetuid, "/usr/bin/su": 0o755 | os.ModeSetuid, "/usr/bin/write": 0o755 | os.ModeSetgid, "/usr/sbin/unix_chkpwd": 0o755 | os.ModeSetuid, "/usr/bin/ls": 0o755} {
		m.put(t, p, "x")
		if err := os.Chmod(m.path(p), mode|0o400); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(m.path(unitDir), 0o700); err != nil {
		t.Fatal(err)
	}
	m.say = func(p Proc) (string, error) {
		if p.Prog == "sshd" {
			return goodSSHD, nil
		}
		return "", nil
	}
	return m, key
}

func TestAnUpgradeClosesTheSystem(t *testing.T) {
	m, key := oldHost(t)
	var out bytes.Buffer
	if err := m.Lockdown(t.Context(), false, &out); err != nil {
		t.Fatal(err, out.String())
	}
	var mods []string
	for _, p := range m.ran("usermod") {
		mods = append(mods, strings.Join(p.Args, " "))
	}
	want := []string{"--shell /usr/sbin/nologin --lock root", "--shell /usr/sbin/nologin --lock sync", "--shell " + console.Program + " --groups  osbcadmin", "--shell /usr/sbin/nologin --lock helper"}
	if !slices.Equal(mods, want) {
		t.Errorf("%q", mods)
	}
	for _, p := range []string{"/usr/bin/sudo", "/usr/bin/su", "/usr/bin/write"} {
		if fi, err := os.Stat(m.path(p)); err != nil || fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			t.Errorf("%s has its right: %v %v", p, fi.Mode(), err)
		}
	}
	if fi, err := os.Stat(m.path("/usr/sbin/unix_chkpwd")); err != nil || fi.Mode()&os.ModeSetuid == 0 {
		t.Error("the check of passwords is broken")
	}
	for _, p := range []string{"/etc/sudoers.d/90-osbcadmin", "/home/osbcadmin/.ssh", "/home/osbcadmin/.config"} {
		if m.exists(p) {
			t.Errorf("%s is still there", p)
		}
	}
	if l := m.get(t, sshdKeys); strings.Count(l, "restrict,pty,command=\"/usr/sbin/osbc-console -osbcadmin\" "+key) != 1 || strings.Contains(l, "/bin/sh") {
		t.Error(l)
	}
	if g := m.get(t, "/boot/grub2/grub.cfg"); !strings.HasPrefix(g, superusers) || !strings.Contains(g, "menuentry 'OSBC appliance' --unrestricted {\n") || !strings.Contains(g, "console=tty0 rd.shell=0 rd.emergency=reboot panic=30\n") || !strings.Contains(g, "initrd /boot/initramfs-5.14.img") {
		t.Error(g)
	}
	if g := m.get(t, "/boot/efi/EFI/rocky/grub.cfg"); !strings.HasPrefix(g, superusers) {
		t.Error(g)
	}
	for _, u := range masked {
		if to, err := os.Readlink(m.path(unitDir + "/" + u)); err != nil || to != "/dev/null" {
			t.Errorf("%s: %s %v", u, to, err)
		}
	}
	if !m.exists("/etc/cloud/cloud-init.disabled") {
		t.Error("cloud-init runs what the hypervisor gives it")
	}
	// the console was tried before anything was taken away
	try := slices.IndexFunc(m.procs, func(p Proc) bool { return p.Prog == "osbc-console" && p.User == AdminUser })
	if mod := slices.IndexFunc(m.procs, func(p Proc) bool { return p.Prog == "usermod" }); try < 0 || try > mod {
		t.Errorf("%d %d", try, mod)
	}

	// again: nothing new, and the way back is still the one of the first time
	back := m.get(t, restoreScript)
	m.put(t, "/etc/passwd", "root:x:0:0:root:/root:/usr/sbin/nologin\nosbcadmin:x:1000:1000::/home/osbcadmin:"+console.Program+"\n")
	if err := m.Lockdown(t.Context(), false, &out); err != nil {
		t.Fatal(err)
	}
	if m.get(t, restoreScript) != back || strings.Count(m.get(t, "/boot/grub2/grub.cfg"), "rd.shell=0") != 1 {
		t.Error("the second time changed something")
	}
}

func TestTheWayBack(t *testing.T) {
	m, _ := oldHost(t)
	before := m.get(t, "/boot/grub2/grub.cfg")
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	s := m.get(t, restoreScript)
	for _, w := range []string{"usermod --shell /bin/bash --groups 'wheel' osbcadmin\n", "usermod --shell /bin/bash root\n", "chmod 4755 /usr/bin/su\n", "chmod 4511 /usr/bin/sudo\n", "chmod 2755 /usr/bin/write\n", "rm -f " + sshdDropIn} {
		if !strings.Contains(s, w) {
			t.Errorf("no %q in\n%s", w, s)
		}
	}
	// run it on the copy of the system, with the programs that only an SBC has left out
	bin := t.TempDir()
	for _, n := range []string{"usermod", "restorecon", "systemctl"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { //nolint:gosec // a program of the test
			t.Fatal(err)
		}
	}
	s = regexp.MustCompile(`([ =])(/(?:usr|etc|var|boot|home)/)`).ReplaceAllString(s, "${1}"+m.dir+"${2}")
	c := exec.CommandContext(t.Context(), "/bin/sh", "-e", "-c", s) //nolint:gosec // the script under test
	c.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v %s\n%s", err, b, s)
	}
	if m.get(t, "/boot/grub2/grub.cfg") != before || !m.exists("/etc/sudoers.d/90-osbcadmin") || !m.exists("/home/osbcadmin/.ssh/authorized_keys") || m.exists(sshdDropIn) || m.exists(unitDir+"/debug-shell.service") {
		t.Error("something did not come back")
	}
	if fi, err := os.Stat(m.path("/usr/bin/su")); err != nil || fi.Mode()&os.ModeSetuid == 0 {
		t.Error("su has no right")
	}
}

func TestNothingIsTakenAwayWhenTheConsoleDoesNotWork(t *testing.T) {
	for name, spoil := range map[string]func(p Proc) (string, error){
		"the console does not answer": func(p Proc) (string, error) {
			if p.Prog == "osbc-console" {
				return "", errExit
			}
			return goodSSHD, nil
		},
		"another file of sshd wins": func(Proc) (string, error) {
			return strings.Replace(goodSSHD, "/etc/osbc-console/authorized_keys", ".ssh/authorized_keys", 1), nil
		},
		"sshd refuses the settings": func(p Proc) (string, error) {
			if p.Prog == "sshd" {
				return "", errExit
			}
			return "", nil
		},
	} {
		m, _ := oldHost(t)
		m.say = spoil
		if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: no error", name)
		}
		if len(m.ran("usermod")) != 0 || !m.exists("/etc/sudoers.d/90-osbcadmin") || !m.exists("/home/osbcadmin/.ssh/authorized_keys") || !m.exists(restoreScript) {
			t.Errorf("%s: the operator is locked out", name)
		}
	}
	m, key := oldHost(t)
	m.put(t, "/home/osbcadmin/.ssh/authorized_keys", "from=\"10.0.0.1\" "+key+"\n")
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err == nil || len(m.ran("usermod")) != 0 {
		t.Error("no key is left, and the shell was taken:", err)
	}
}

func TestSomebodyCanStillLogIn(t *testing.T) {
	m, _ := oldHost(t)
	if err := os.RemoveAll(m.path("/home/osbcadmin/.ssh")); err != nil {
		t.Fatal(err)
	}
	m.put(t, "/etc/shadow", "osbcadmin:!:1::::::\n")
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err == nil || len(m.ran("usermod")) != 0 {
		t.Error("no key and no password, and the shell was taken")
	}
	m.put(t, "/etc/shadow", "osbcadmin:$6$a$b:1::::::\n")
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Error("the local console is a way in:", err)
	}
}

func TestTheLockdownRunsInItsOwnUnit(t *testing.T) {
	m, _ := oldHost(t)
	if err := os.MkdirAll(m.path("/run/systemd/system"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := m.StartLockdown(t.Context(), &bytes.Buffer{}); err != nil || len(m.procs) != 2 || m.procs[1].Args[1] != "osbc-console-lockdown.service" {
		t.Fatal(err, m.procs)
	}
	m.say = func(Proc) (string, error) { return "", errExit }
	if m.StartLockdown(t.Context(), &bytes.Buffer{}) == nil {
		t.Error("a failure is not told, and the upgrade goes on")
	}
}

func TestWhereTheLockdownDoesNothing(t *testing.T) {
	m, _ := oldHost(t)
	if err := os.Remove(m.path(applianceMark)); err != nil {
		t.Fatal(err)
	}
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil || len(m.procs) != 0 {
		t.Fatal(err, m.procs)
	}
}

func TestATestImageSaysSoAndOnlyItHasRoot(t *testing.T) {
	m, _ := oldHost(t)
	if err := m.Lockdown(t.Context(), true, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if m.exists(testDropIn) || m.exists(restoreScript) || len(m.ran("systemctl")) != 0 {
		t.Fatal("an image is not made like this")
	}
	m, _ = oldHost(t)
	m.put(t, TestMarker, "")
	var out bytes.Buffer
	if err := m.Lockdown(t.Context(), false, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.get(t, testDropIn), "PermitRootLogin prohibit-password") || !strings.Contains(out.String(), "TEST IMAGE") {
		t.Error(out.String())
	}
	if err := os.Remove(m.path(TestMarker)); err != nil {
		t.Fatal(err)
	}
	if err := m.Lockdown(t.Context(), false, &out); err != nil || m.exists(testDropIn) {
		t.Error("root stays without the marker")
	}
}

func TestABootMenuThatIsNotOursIsLeftAlone(t *testing.T) {
	for _, s := range []string{"", "menuentry \"x\" {\n linux /vmlinuz\n}\n", oldGRUB + "submenu 'y' {\n}\n", oldGRUB + "menuentry x --class y {\n}\n"} {
		if got, ok := lockGRUB(s); ok || got != s {
			t.Errorf("%q", got)
		}
	}
}
