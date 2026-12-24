// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
)

const goodSSHD = "allowusers osbcadmin\npermitrootlogin no\nauthorizedprincipalsfile none\nauthorizedprincipalscommand none\ntrustedusercakeys none\nhostbasedauthentication no\ngssapiauthentication no\nkerberosauthentication no\nauthorizedkeysfile /etc/osbc-console/authorized_keys\nauthorizedkeyscommand none\npasswordauthentication no\nkbdinteractiveauthentication no\ndisableforwarding yes\npermituserrc no\npermituserenvironment no\npubkeyauthentication yes\nauthenticationmethods any\nforcecommand none\nchrootdirectory none\nmaxsessions 10\n"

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
		switch p.Prog {
		case "sshd":
			return goodSSHD, nil
		case "lsblk":
			return lsblkOf(inner), nil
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
	if l := m.get(t, sshdKeys); strings.Count(l, "restrict,pty,command=\"/usr/sbin/osbc-console -osbcadmin "+printOf(t, key)+"\" "+key) != 1 || strings.Contains(l, "/bin/sh") {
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
	for _, w := range []string{"usermod --shell /bin/bash --groups 'wheel' osbcadmin\n", "usermod --shell /bin/bash 'root'\n", "chmod 4755 /usr/bin/su\n", "chmod 4511 /usr/bin/sudo\n", "chmod 2755 /usr/bin/write\n", "rm -f " + sshdDropIn} {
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
	m.say = func(Proc) (string, error) {
		return strings.Replace(goodSSHD, "permitrootlogin no", "allowusers root\npermitrootlogin without-password", 1), nil
	}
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
	m.say = func(Proc) (string, error) { return goodSSHD, nil }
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

// uefi makes the old host one that started with UEFI: its EFI partition is not mounted, as the installer leaves it.
func (m *machine) uefi(t *testing.T, stub string) (esp string) {
	t.Helper()
	esp = m.path(espDir) // what mount would show there
	m.put(t, "/sys/firmware/efi/fw_platform_size", "64")
	if stub != "" {
		m.put(t, espDir+"/"+espStub, stub)
	}
	m.say = func(p Proc) (string, error) {
		switch p.Prog {
		case "sshd":
			return goodSSHD, nil
		case "lsblk":
			return lsblkOf(
				`{"name":"sdb","path":"/dev/sdb","type":"disk","children":[{"name":"sdb1","path":"/dev/sdb1","type":"part","fstype":"vfat","label":"OSBC-EFI","uuid":"0000-0001","mountpoints":[null]}]}`,
				`{"name":"sda","path":"/dev/sda","type":"disk","children":[{"name":"sda2","path":"/dev/sda2","type":"part","fstype":"vfat","label":"OSBC-EFI","uuid":"12AB-34CD","mountpoints":[null]},{"name":"sda3","path":"/dev/sda3","type":"part","children":[{"name":"r","path":"/dev/mapper/r","type":"crypt","fstype":"xfs","label":"osbc-root","mountpoints":["/"]}]}]}`), nil
		}
		return "", nil
	}
	return esp
}

const oldStub = "search --no-floppy --fs-uuid 1 --set=root\nconfigfile /boot/grub2/grub.cfg\n"

func TestTheStartFileOfUEFIIsClosedToo(t *testing.T) {
	m, _ := oldHost(t)
	m.uefi(t, oldStub)
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if g := m.get(t, espDir+"/"+espStub); g != superusers+oldStub {
		t.Error(g)
	}
	n := 0
	for _, p := range m.ran("mount") {
		n++
		if a := strings.Join(p.Args, " "); a != "-t vfat -o rw,nodev,nosuid,noexec -- /dev/sda2 "+m.path(espDir) {
			t.Error(a)
		}
	}
	if n == 0 || len(m.ran("umount")) != n {
		t.Errorf("%d mounts, %d unmounts", n, len(m.ran("umount")))
	}
	if s := m.get(t, restoreScript); !strings.Contains(s, "/dev/disk/by-uuid/12AB-34CD /run/osbc-esp && { cp $b/esp-1.cfg /run/osbc-esp/EFI/rocky/grub.cfg;") || m.get(t, beforeDir+"/esp-1.cfg") != oldStub {
		t.Error("no way back for the start file:", s)
	}
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil || m.get(t, espDir+"/"+espStub) != superusers+oldStub {
		t.Error("the second time is another one:", err)
	}
}

func TestAStartFileThatCannotBeClosedStopsTheLockdown(t *testing.T) {
	for name, spoil := range map[string]func(m *machine, old func(Proc) (string, error)) func(Proc) (string, error){
		"no partition": func(_ *machine, old func(Proc) (string, error)) func(Proc) (string, error) {
			return func(p Proc) (string, error) {
				if p.Prog == "lsblk" {
					return lsblkOf(inner), nil
				}
				return old(p)
			}
		},
		"it does not mount": func(_ *machine, old func(Proc) (string, error)) func(Proc) (string, error) {
			return func(p Proc) (string, error) {
				if p.Prog == "mount" {
					return "", errExit
				}
				return old(p)
			}
		},
		"no start file": func(m *machine, old func(Proc) (string, error)) func(Proc) (string, error) {
			_ = os.Remove(m.path(espDir + "/" + espStub))
			return old
		},
		"another start file": func(m *machine, old func(Proc) (string, error)) func(Proc) (string, error) {
			_ = os.WriteFile(m.path(espDir+"/"+espStub), []byte("chainloader x\n"), 0o600)
			return old
		},
	} {
		m, _ := oldHost(t)
		m.uefi(t, oldStub)
		m.say = spoil(m, m.say)
		if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err == nil || len(m.ran("usermod")) != 0 || m.exists(closedMark) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAKeyThatWasRemovedStaysRemoved(t *testing.T) {
	m, key := oldHost(t)
	gone, _ := sshKeyOf(t)
	m.put(t, adminKeys, gone+" of before the upgrade that was undone\n")
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if l := m.get(t, sshdKeys); strings.Contains(l, gone) || !strings.Contains(l, key) {
		t.Error(l)
	}
	s := m.get(t, restoreScript)
	for _, p := range []string{adminKeys, sshdKeys, closedMark} {
		if !strings.Contains(s, " "+p) {
			t.Errorf("%s stays after the way back", p)
		}
	}
}

func TestALockdownThatWasCutOffIsCompleted(t *testing.T) {
	// every program it starts, and then every step after the last of them, is a place where it can end
	for n := range 14 {
		m, key := oldHost(t)
		good, count := m.say, 0
		m.say = func(p Proc) (string, error) {
			if count++; count > n && p.Prog != "restorecon" && p.Prog != "sysctl" {
				return "", errExit
			}
			// what usermod did is there the next time
			if p.Prog == "usermod" && p.Args[len(p.Args)-1] == AdminUser {
				m.put(t, "/etc/passwd", strings.Replace(m.get(t, "/etc/passwd"), "/home/osbcadmin:/bin/bash", "/home/osbcadmin:"+console.Program, 1))
			}
			return good(p)
		}
		if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err == nil {
			if n < 5 {
				t.Fatalf("%d: it did not end early", n)
			}
			continue
		}
		if m.exists(closedMark) {
			t.Errorf("%d: it says that it is done", n)
		}
		kept := m.exists(beganMark)
		back := ""
		if kept {
			back = m.get(t, restoreScript)
		}
		m.say = good
		if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		if m.exists("/home/osbcadmin/.config") || !m.exists(beforeDir+"/home/.ssh/authorized_keys") || !m.exists(closedMark) || !strings.Contains(m.get(t, sshdKeys), key) || m.exists("/etc/sudoers.d/90-osbcadmin") {
			t.Errorf("%d: not completed", n)
		}
		if kept && m.get(t, restoreScript) != back || !strings.Contains(m.get(t, restoreScript), "usermod --shell /bin/bash --groups 'wheel' osbcadmin") {
			t.Errorf("%d: the way back is lost", n)
		}
	}
}

func TestEveryAccountIsClosedOrNamed(t *testing.T) {
	m, _ := oldHost(t)
	m.put(t, "/etc/passwd", m.get(t, "/etc/passwd")+"john.doe:x:1002:1002::/home/john:/bin/bash\nSupport:x:0:0::/root:/bin/sh\nhost$:x:1003:1003::/:/tmp/nologin\n")
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range m.ran("usermod") {
		names = append(names, p.Args[len(p.Args)-1])
	}
	for _, n := range []string{"john.doe", "Support", "host$"} {
		if !slices.Contains(names, n) {
			t.Errorf("%s is open", n)
		}
	}
	for _, l := range []string{"we ird:x:0:0::/:/bin/sh\n", "-x:x:0:0::/:/bin/sh\n", "short:x:0\n", "sh:x:0:0::/:/bin/sh -x\n"} {
		m, _ := oldHost(t)
		m.put(t, "/etc/passwd", m.get(t, "/etc/passwd")+l)
		if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), strings.Split(l, ":")[0]) || len(m.ran("usermod")) != 0 {
			t.Errorf("%q: %v", l, err)
		}
	}
}

func TestNoOtherFileOpensSSH(t *testing.T) {
	for _, l := range []string{"allowusers support", "permitrootlogin yes", "trustedusercakeys /etc/ssh/ca.pub", "authorizedprincipalsfile /etc/p", "hostbasedauthentication yes", "gssapiauthentication yes", "kerberosauthentication yes"} {
		m, _ := oldHost(t)
		m.say = func(Proc) (string, error) {
			k, _, _ := strings.Cut(l, " ")
			if k == "allowusers" {
				return goodSSHD + l + "\n", nil
			}
			return regexp.MustCompile(`(?m)^`+k+` .*$`).ReplaceAllString(goodSSHD, l), nil
		}
		if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err == nil || len(m.ran("usermod")) != 0 {
			t.Errorf("%s: %v", l, err)
		}
	}
	for l, ok := range map[string]bool{
		"Match User support\n  PermitRootLogin yes\n": false, "  mAtCh\tall\n": false, "\"Match\" all\n": false, "Match=all\n": false, "Include /etc/ssh/more\n": false, "# Match all\n": true, "MatchMe\n": true,
		"Include /etc/ssh/sshd_config.d/*.conf\n": true, "Include /etc/crypto-policies/back-ends/opensshserver.config\n": true, "Include /etc/ssh/sshd_config.d/*.conf /tmp/x\n": false,
	} {
		for _, p := range []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/99-site.conf"} {
			m, _ := oldHost(t)
			m.put(t, p, "Port 22\n"+l)
			if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); (err == nil) != ok {
				t.Errorf("%s: %q: %v", p, l, err)
			}
		}
	}
}

func TestWhatIsStillOpenIsToldInTheStatus(t *testing.T) {
	m, _ := oldHost(t)
	m.put(t, "/boot/grub2/grub.cfg", oldGRUB+"submenu 'y' {\n}\n")
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	out, _ := m.line(t, "show status")
	if !strings.Contains(out, "BOOT MENU") || !strings.Contains(out, "RESTART") {
		t.Error(out)
	}
	m.put(t, "/boot/grub2/grub.cfg", oldGRUB)
	m.put(t, "/etc/passwd", "root:x:0:0:root:/root:/usr/sbin/nologin\nosbcadmin:x:1000:1000::/home/osbcadmin:"+console.Program+"\n")
	_ = os.Remove(m.path(untilRestart)) // it is in /run
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if out, _ = m.line(t, "show status"); strings.Contains(out, "BOOT MENU") || strings.Contains(out, "RESTART") {
		t.Error(out)
	}
}

func TestALeftoverOfAMediumGoesFirst(t *testing.T) {
	m := newMachine(t)
	m.plug(inner, stick)
	m.put(t, "/proc/self/mountinfo", "1 2 8:1 / "+m.path(mediumDir)+" rw - vfat /dev/sdz1 rw\n")
	good := m.say
	m.say = func(p Proc) (string, error) {
		if p.Prog == "umount" {
			m.put(t, "/proc/self/mountinfo", "")
		}
		return good(p)
	}
	m.put(t, mediumDir+"/x.lic", "x")
	m.line(t, "license install usb x.lic")
	var got []string
	for _, p := range m.procs {
		if p.Prog == "mount" || p.Prog == "umount" {
			got = append(got, p.Prog)
		}
	}
	if !slices.Equal(got, []string{"umount", "mount", "umount"}) {
		t.Error(got)
	}
}

func printOf(t *testing.T, line string) string {
	t.Helper()
	k, err := sshkey.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	return k.Fingerprint()
}

func TestASettingOfSSHThatLetsNobodyInStopsTheLockdown(t *testing.T) {
	for _, l := range []string{"allowgroups wheel", "denyusers osbcadmin", "denygroups osbcadmin", "authenticationmethods publickey,password", "forcecommand /bin/true", "chrootdirectory /srv", "maxsessions 0"} {
		t.Run(l, func(t *testing.T) {
			m, _ := oldHost(t)
			good, name := m.say, strings.Fields(l)[0]
			m.say = func(p Proc) (string, error) {
				if p.Prog == "sshd" {
					return regexp.MustCompile(`(?m)^`+name+` .*\n`).ReplaceAllString(goodSSHD, "") + l + "\n", nil
				}
				return good(p)
			}
			err := m.Lockdown(t.Context(), false, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), name) || len(m.ran("usermod")) != 0 || m.exists(closedMark) {
				t.Fatalf("nobody could log in any more: %v", err)
			}
			// the page Upgrade shows it: nobody can read the journal
			if b := m.get(t, failedWhy); !strings.Contains(b, name) {
				t.Errorf("the reason is not kept: %q", b)
			}
		})
	}
}

// closedHost is an SBC that was closed before.
func closedHost(t *testing.T) *machine {
	t.Helper()
	m, _ := oldHost(t)
	m.uefi(t, oldStub)
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	m.put(t, "/etc/passwd", "root:x:0:0:root:/root:/usr/sbin/nologin\nosbcadmin:x:1000:1000::/home/osbcadmin:"+console.Program+"\n")
	m.procs = nil
	return m
}

// The way back runs the lockdown too: a failure that lasts must not leave the node on neither release.
func TestAClosedSystemGoesOnAndTellsWhatFailed(t *testing.T) {
	fails := func(prog string, arg string) func(t *testing.T, m *machine) {
		return func(_ *testing.T, m *machine) {
			good := m.say
			m.say = func(p Proc) (string, error) {
				if p.Prog == prog && (arg == "" || slices.Contains(p.Args, arg)) {
					return "", errExit
				}
				return good(p)
			}
		}
	}
	for name, c := range map[string]struct {
		spoil func(t *testing.T, m *machine)
		say   string
	}{
		"the EFI partition does not mount": {fails("mount", ""), "EFI partition"},
		"the disks cannot be listed":       {fails("lsblk", ""), "EFI partition"},
		"another start file":               {func(t *testing.T, m *machine) { m.put(t, espDir+"/"+espStub, "chainloader x\n") }, "EFI partition"},
		"sshd refuses the settings":        {fails("sshd", ""), "SSH service"},
		"another file of sshd wins": {func(_ *testing.T, m *machine) {
			good := m.say
			m.say = func(p Proc) (string, error) {
				if p.Prog == "sshd" {
					return goodSSHD + "denyusers osbcadmin\n", nil
				}
				return good(p)
			}
		}, "denyusers"},
		"systemd does not read the units": {fails("systemctl", "daemon-reload"), "console does not start"},
		"the console does not answer":     {fails("osbc-console", ""), "does not answer"},
		"the keys are not watched":        {fails("systemctl", "osbc-console-keys.path"), "SSH keys"},
		"sshd does not load":              {fails("systemctl", "reload"), "SSH service"},
		"an account that cannot be read": {func(t *testing.T, m *machine) {
			m.put(t, "/etc/passwd", m.get(t, "/etc/passwd")+"we ird:x:0:0::/:/bin/sh\n")
		}, "we ird"},
		"osbcadmin is gone":                 {func(t *testing.T, m *machine) { m.put(t, "/etc/passwd", "root:x:0:0:root:/root:/usr/sbin/nologin\n") }, "no account"},
		"an account that cannot be changed": {fails("usermod", ""), "cannot be changed"},
		"a unit that cannot be masked": {func(t *testing.T, m *machine) {
			_ = os.Remove(m.path(unitDir + "/debug-shell.service"))
			m.put(t, unitDir+"/debug-shell.service/x", "")
		}, "debug-shell.service"},
		"a file of ours is a folder": {func(t *testing.T, m *machine) {
			_ = os.Remove(m.path(sshdDropIn))
			m.put(t, sshdDropIn+"/x", "")
		}, "00-osbc-console.conf"},
		"the boot menu is a folder": {func(t *testing.T, m *machine) {
			_ = os.Remove(m.path("/boot/grub2/grub.cfg"))
			m.put(t, "/boot/grub2/grub.cfg/x", "")
		}, "boot menu"},
	} {
		t.Run(name, func(t *testing.T) {
			m := closedHost(t)
			good := m.say
			c.spoil(t, m)
			spoilt := m.say
			m.say = func(p Proc) (string, error) {
				if !m.exists(closedMark) {
					t.Errorf("a power loss at %s would make an open system of it", p.Prog)
				}
				return spoilt(p)
			}
			var out bytes.Buffer
			if err := m.Lockdown(t.Context(), false, &out); err != nil {
				t.Fatalf("no upgrade and no way back any more: %v", err)
			}
			if !m.exists(closedMark) || strings.Contains(out.String(), "is closed now") {
				t.Error("the system does not count as closed any more")
			}
			if l := spool.ReadTrouble(m.path(spool.TroubleFile)); !strings.Contains(strings.Join(l, "\n"), c.say) {
				t.Errorf("it is not told: %q", l)
			}
			// one failure does not keep the others from their work
			for _, w := range []string{"console", "keys.path"} {
				if !slices.ContainsFunc(m.procs, func(p Proc) bool { return strings.Contains(p.Prog+" "+strings.Join(p.Args, " "), w) }) {
					t.Errorf("it stopped before %s", w)
				}
			}
			m.say = good
			if s, _ := m.line(t, "show status"); !strings.Contains(s, "NOT CHECKED") || !strings.Contains(s, c.say) || strings.Contains(s, "BOOT MENU") {
				t.Errorf("show status: %s", s)
			}
		})
	}
	// it ends with a lockdown that finds nothing
	m := closedHost(t)
	good := m.say
	fails("mount", "")(t, m)
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil || !m.exists(spool.TroubleFile) {
		t.Fatal(err)
	}
	m.say = good
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil || m.exists(spool.TroubleFile) {
		t.Error("the alarm stays:", err)
	}
}

// With settings that sshd does not take, or that let nobody in, the running one goes on with the good ones.
func TestSSHIsNotLoadedWithSettingsThatAreWrong(t *testing.T) {
	m := closedHost(t)
	good := m.say
	m.say = func(p Proc) (string, error) {
		if p.Prog == "sshd" {
			return goodSSHD + "allowgroups wheel\n", nil
		}
		return good(p)
	}
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(m.ran("systemctl"), func(p Proc) bool { return slices.Contains(p.Args, "reload") }) {
		t.Error("the SSH service got settings that let nobody in")
	}
}

func TestTheReasonOfAFailureReachesTheOperator(t *testing.T) {
	for _, closed := range []bool{false, true} {
		m, _ := oldHost(t)
		if closed {
			m = closedHost(t)
		}
		if err := os.MkdirAll(m.path("/run/systemd/system"), 0o700); err != nil {
			t.Fatal(err)
		}
		m.put(t, failedWhy, "of the last time\n")
		m.say = func(p Proc) (string, error) {
			if slices.Contains(p.Args, "start") {
				if m.exists(failedWhy) {
					t.Error("an old reason is still there")
				}
				m.put(t, failedWhy, "another file changes \"allowgroups\"\n")
				return "", errExit
			}
			return "", nil
		}
		err := m.StartLockdown(t.Context(), &bytes.Buffer{})
		if closed {
			if err != nil || !strings.Contains(strings.Join(spool.ReadTrouble(m.path(spool.TroubleFile)), ""), "allowgroups") {
				t.Errorf("closed: %v", err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "allowgroups") {
			t.Errorf("open: %v", err)
		}
	}
}

func TestTheStartFileOfUEFIOnAMachineStartedByTheBIOS(t *testing.T) {
	m, _ := oldHost(t)
	m.uefi(t, oldStub)
	if err := os.RemoveAll(m.path("/sys/firmware/efi")); err != nil {
		t.Fatal(err)
	}
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m.get(t, espDir+"/"+espStub), superusers) || !strings.Contains(m.get(t, restoreScript), "12AB-34CD") {
		t.Error("whoever switches the machine to UEFI has a command line")
	}
	// what goes wrong there stops nothing, and is told
	m, _ = oldHost(t)
	m.uefi(t, "chainloader x\n")
	if err := os.RemoveAll(m.path("/sys/firmware/efi")); err != nil {
		t.Fatal(err)
	}
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil || !m.exists(closedMark) || !m.exists(spool.TroubleFile) {
		t.Error(err)
	}
	// without the partition there is nothing to tell
	m, _ = oldHost(t)
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil || m.exists(spool.TroubleFile) {
		t.Error(err)
	}
}

// Without a key there is only the screen: the console is tried all the same.
func TestTheConsoleIsTriedAsSSHWouldStartIt(t *testing.T) {
	m, key := oldHost(t)
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if p := m.ran("osbc-console"); len(p) != 1 || p[0].Args[1] != console.Program+" -osbcadmin "+printOf(t, key) {
		t.Errorf("%+v", p)
	}
	m, _ = oldHost(t)
	_ = os.RemoveAll(m.path("/home/osbcadmin/.ssh"))
	m.put(t, "/etc/shadow", "osbcadmin:$6$a$b:1::::::\n")
	if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if p := m.ran("osbc-console"); len(p) != 1 || p[0].Args[1] != console.Program+" "+console.ArgCheck {
		t.Errorf("%+v", p)
	}
}

// The power goes at each of the programs the lockdown starts, one after the other.
func TestAPowerLossAtEveryStep(t *testing.T) {
	type cut struct{}
	cuts := 0
	for n := range 60 {
		m, key := oldHost(t)
		m.uefi(t, oldStub)
		base := m.say
		i, armed := 0, true
		m.say = func(p Proc) (string, error) {
			if armed && i == n {
				panic(cut{})
			}
			i++
			if p.Prog == "usermod" {
				name := p.Args[len(p.Args)-1]
				var l []string
				for a := range strings.SplitSeq(m.get(t, "/etc/passwd"), "\n") {
					f := strings.Split(a, ":")
					if f[0] == name {
						f[6] = p.Args[1]
					}
					l = append(l, strings.Join(f, ":"))
				}
				m.put(t, "/etc/passwd", strings.Join(l, "\n"))
			}
			return base(p)
		}
		was := false
		func() {
			defer func() {
				if r := recover(); r != nil {
					if _, ok := r.(cut); !ok {
						panic(r)
					}
					was = true
				}
			}()
			if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
				t.Fatal(err)
			}
		}()
		if !was {
			break
		}
		cuts++
		half := m.exists(closedMark)
		armed = false
		if err := m.Lockdown(t.Context(), false, &bytes.Buffer{}); err != nil {
			t.Errorf("cut %d: the next time: %v", n, err)
			continue
		}
		s := m.get(t, restoreScript)
		for what, ok := range map[string]bool{
			"half of it counts as done": !half, "it is not done": m.exists(closedMark), "the home is still there": !m.exists("/home/osbcadmin/.config"), "the home is not kept": m.exists(beforeDir + "/home/.config"),
			"sudo is still there": !m.exists("/etc/sudoers.d/90-osbcadmin"), "the rules are not kept": m.exists(beforeDir + "/sudoers.d/90-osbcadmin"), "the key is lost": strings.Contains(m.get(t, sshdKeys), key),
			"the way back is lost": strings.Contains(s, "chmod 4511 /usr/bin/sudo") && strings.Contains(s, "--shell /bin/bash --groups 'wheel' osbcadmin") && strings.Contains(s, "usermod --shell /bin/zsh 'helper'"),
			"the old menu is lost": m.get(t, beforeDir+"/grub.cfg") == oldGRUB && m.get(t, beforeDir+"/esp-1.cfg") == oldStub, "the start file is open": strings.HasPrefix(m.get(t, espDir+"/"+espStub), superusers),
		} {
			if !ok {
				t.Errorf("cut %d: %s", n, what)
			}
		}
	}
	if cuts < 10 {
		t.Errorf("only %d places", cuts)
	}
}

const rockyIssue = "\\S\nKernel \\r on \\m\n"

// The screen above the login says which product this is, before the set-up too, and nothing of what it is made of.
func TestTheLoginScreenNamesTheProductAlone(t *testing.T) {
	for name, image := range map[string]bool{"in the build of the appliance": true, "at an upgrade": false} {
		m, _ := oldHost(t)
		m.put(t, "/etc/issue", rockyIssue)
		m.put(t, "/etc/issue.net", rockyIssue)
		if err := m.Lockdown(t.Context(), image, io.Discard); err != nil {
			t.Fatal(name, err)
		}
		for _, f := range []string{"/etc/issue", "/etc/issue.net"} {
			if s := m.get(t, f); strings.Contains(s, "\\") || !strings.Contains(s, "OSBC Session Border Controller\n") {
				t.Errorf("%s: %s is %q", name, f, s)
			}
		}
		if !strings.Contains(m.get(t, sshdDropIn), "\nBanner /usr/share/osbc/ssh-banner\n") {
			t.Errorf("%s: SSH does not say what this is", name)
		}
	}
	m, _ := oldHost(t)
	m.put(t, TestMarker, "x")
	m.put(t, "/etc/issue", rockyIssue)
	if err := m.Lockdown(t.Context(), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if s := m.get(t, "/etc/issue"); !strings.Contains(s, "OSBC TEST IMAGE: root can log in") {
		t.Errorf("a test image does not say so: %q", s)
	}
	if s := m.get(t, "/etc/sysctl.d/99-osbc-console.conf"); !strings.Contains(s, "\nkernel.printk = 4 4 1 4\n") {
		t.Errorf("the kernel writes its notes over the login: %s", s)
	}
	const set = "\nOSBC Session Border Controller\nHost name       \\n\nWeb interface   https://10.0.0.5:8443 (as of 2026-12-23)\n\n"
	m, _ = oldHost(t)
	m.put(t, "/etc/issue", set)
	if err := m.Lockdown(t.Context(), false, io.Discard); err != nil {
		t.Fatal(err)
	}
	if s := m.get(t, "/etc/issue"); s != set {
		t.Errorf("the address of the web interface is gone: %q", s)
	}
}
