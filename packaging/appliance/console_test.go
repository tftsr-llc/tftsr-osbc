// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func file(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name) //nolint:gosec // a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The image is closed by the program that closes an SBC that is upgraded, after everything that could open it again.
func TestTheImageIsClosed(t *testing.T) {
	c := file(t, "Containerfile")
	i := strings.Index(c, "osbc-console-helper lockdown image")
	if i < 0 {
		t.Fatal("the image is not closed")
	}
	for _, before := range []string{"install.sh appliance", "/boot/grub2/grub.cfg", "sshd_config.d/", "systemctl enable"} {
		if j := strings.LastIndex(c, before); j < 0 || j > i {
			t.Errorf("%q comes after the lockdown", before)
		}
	}
	for _, l := range strings.Split(file(t, "../rpms.list"), "\n") {
		if regexp.MustCompile(`^(sbc|appliance) (sudo|cloud-init|nmap|telnet|tcpdump|openssh-clients)$`).MatchString(l) {
			t.Errorf("the image installs %s", l)
		}
	}
	if m := regexp.MustCompile(`ARG OSBC_TEST_ACCESS=(\d)`).FindStringSubmatch(c); m == nil || m[1] != "0" {
		t.Error("an image is a test image without being asked for")
	}
}

// A test image has root access: whoever builds one says so, its files say so, and a release cannot contain it.
func TestATestImageIsNeverARelease(t *testing.T) {
	iso, build, check := file(t, "../iso/build.sh"), file(t, "build.sh"), file(t, "check-appliance.sh")
	if !strings.Contains(iso, `[ "$test_image" = 0 ] || [ -z "${SIGN_VAULT_KEY:-}" ] || die`) {
		t.Error("a test image can be signed with the key of the releases")
	}
	if !strings.Contains(iso, `[ "$test_image" = 0 ] || OSBC_TEST_RELEASE=1`) || !strings.Contains(iso, `[ "$OSBC_TEST_RELEASE" != 1 ] || name=osbc-$OSBC_VERSION-test.iso`) || !strings.Contains(build, "name=$name-test") {
		t.Error("the name does not say that it is for tests")
	}
	sbc := file(t, "../sbc/Containerfile")
	for _, want := range []string{`if [ "$OSBC_TEST_RELEASE" = 1 ]; then release=0.test; fi`, `rpm.vercmp`} { // the package too, and it is older than the one of the release
		if !strings.Contains(sbc, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
	if !strings.Contains(iso, `"osbc-$OSBC_VERSION-$package_release.x86_64.rpm"`) || !strings.Contains(iso, `[ "$OSBC_TEST_RELEASE" != 1 ] || package_release=0.test`) {
		t.Error("a medium can hold the package of the other kind")
	}
	if !strings.Contains(check, `check "the image is a release, or a test image`) {
		t.Error("the image is not checked for it")
	}
	i, j := strings.Index(check, "right_kind_of_image() {"), strings.Index(check, "# The shell of every account")
	if i < 0 || j < i {
		t.Fatal("the check is not where this test looks for it")
	}
	run := func(kind string, prepare func(root string)) bool {
		root := t.TempDir()
		for _, d := range []string{"etc/osbc", "etc/ssh/sshd_config.d"} {
			if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		prepare(root)
		c := exec.CommandContext(t.Context(), "/bin/sh", "-c", "root=$1; test_image=$2; marker=$root/etc/osbc/TEST-IMAGE\n"+check[i:j]+"\nright_kind_of_image", "sh", root, kind) //nolint:gosec // the script of this repository
		return c.Run() == nil
	}
	put := func(root, name, s string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	marked := func(root string) {
		put(root, "etc/osbc/TEST-IMAGE", "x")
		put(root, "etc/issue", "*** OSBC TEST IMAGE\n")
	}
	plain := func(root string) { put(root, "etc/issue", "x\n") }
	for name, got := range map[string]bool{
		"a release":                                 run("0", plain),
		"a test image that is asked for":            run("1", marked),
		"a release with the marker":                 !run("0", marked),
		"a release with root's keys":                !run("0", func(r string) { plain(r); put(r, "etc/ssh/sshd_config.d/00-a-osbc-test-image.conf", "") }),
		"a test image that does not say what it is": !run("1", plain),
		"an option that is neither":                 !run("yes", marked),
	} {
		if !got {
			t.Errorf("wrong for %s", name)
		}
	}
}

// The screen above the login, on a serial line too, says which product and version this is, and nothing of what it is made of. The greeting of SSH names the product alone:
// everybody on the network can read it, and the version would tell an attacker what to try.
func TestTheLoginNamesTheProductAlone(t *testing.T) {
	spec, check := file(t, "../osbc/osbc.spec"), file(t, "check-appliance.sh")
	for _, want := range []string{"%{buildroot}/etc/issue.d/osbc.issue", "%{buildroot}/usr/share/osbc/ssh-banner", "\n%attr(0644,root,root) /etc/issue.d/osbc.issue\n", "\n%attr(0644,root,root) /usr/share/osbc/ssh-banner\n"} {
		if !strings.Contains(spec, want) {
			t.Errorf("the package lacks %s", want)
		}
	}
	if !strings.Contains(spec, "\necho 'OSBC Session Border Controller' > %{buildroot}/usr/share/osbc/ssh-banner\n") {
		t.Error("the greeting of SSH is not the product alone")
	}
	i, j := strings.Index(check, "names_the_product_alone() {"), strings.Index(check, "# The shell of every account")
	if i < 0 || j < i || !strings.Contains(check, `check "the login names the product alone, and its version on the screen only" names_the_product_alone`) {
		t.Fatal("the image is not checked for it")
	}
	for name, x := range map[string]struct {
		change map[string]string
		good   bool
	}{
		"as built":             {nil, true},
		"the system's own":     {map[string]string{"etc/issue": "\\S\nKernel \\r on \\m\n"}, false},
		"the kernel":           {map[string]string{"etc/issue": "OSBC Session Border Controller\nLinux 5.14\n"}, false},
		"the net form":         {map[string]string{"etc/issue.net": "Rocky Linux 9.9\n"}, false},
		"another file":         {map[string]string{"etc/issue.d/cockpit.issue": "\\S\n"}, false},
		"no version":           {map[string]string{"etc/issue.d/osbc.issue": "\n"}, false},
		"SSH with the version": {map[string]string{"usr/share/osbc/ssh-banner": "OSBC Session Border Controller 1.2.3\n"}, false},
		"SSH with a line more": {map[string]string{"usr/share/osbc/ssh-banner": "OSBC Session Border Controller\nVersion 1.2.3\n"}, false},
		"SSH without a word":   {map[string]string{"usr/share/osbc/ssh-banner": ""}, false},
		"the net form with it": {map[string]string{"etc/issue.net": "OSBC Session Border Controller 1.2.3\n"}, false},
	} {
		root := t.TempDir()
		files := map[string]string{"etc/issue": "\nOSBC Session Border Controller\n", "etc/issue.net": "\nOSBC Session Border Controller\n", "etc/issue.d/osbc.issue": "Version         1.2.3\n\n", "usr/share/osbc/ssh-banner": "OSBC Session Border Controller\n"}
		maps.Copy(files, x.change)
		for p, s := range files {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		c := exec.CommandContext(t.Context(), "/bin/sh", "-c", "root=$1\nchroot() { echo 1.2.3; }\n"+check[i:j]+"\nnames_the_product_alone", "sh", root) //nolint:gosec // the script of this repository
		if got := c.Run() == nil; got != x.good {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The live system of the installer ISO starts the installer and nothing else.
func TestTheInstallerISOHasNoOtherWayIn(t *testing.T) {
	g, c := file(t, "../iso/grub.cfg"), file(t, "../iso/Containerfile")
	for _, l := range strings.Split(g, "\n") {
		if strings.HasPrefix(l, "menuentry ") && !strings.Contains(l, " --unrestricted {") {
			t.Errorf("the entry asks for a password nobody has: %s", l)
		}
	}
	for _, want := range []string{"\nset superusers=\"nobody\"\n", " rd.shell=0 rd.emergency=halt "} {
		if !strings.Contains(g, want) {
			t.Errorf("the menu lacks %q", want)
		}
	}
	for _, u := range []string{"getty@", "serial-getty@", "autovt@", "console-getty", "systemd-logind", "sshd", "debug-shell"} {
		if !strings.Contains(c, " "+u+" ") {
			t.Errorf("%s can start", u)
		}
	}
	for _, u := range []string{"emergency", "rescue"} {
		if !strings.Contains(c, "/layer/etc/systemd/system/"+u+".service.d/90-osbc-console.conf") {
			t.Errorf("%s opens a shell", u)
		}
	}
	if tgt := file(t, "../iso/osbc-installer.target"); !strings.Contains(tgt, "Wants=dbus.socket osbc-installer@tty1.service osbc-installer@ttyS0.service\n") {
		t.Error("the live system starts something else")
	}
}
