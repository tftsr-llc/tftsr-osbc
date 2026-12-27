// SPDX-License-Identifier: AGPL-3.0-only

package appliance

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// An upgrade is refused without a verified copy of the release that runs (docs/UPGRADE.md). The installer of the ISO puts it on its disks; the disk of the qcow2
// gets it when it is built, or every node made of it could never be upgraded.

// fakeRPM answers the three questions the check asks. A package file holds "NAME HEADER", and what is installed is a file of that under ROOT/installed.
const fakeRPM = `#!/bin/sh
case "$1 $2" in
"--root "*) root=$2; for a; do last=$a; done
    case "$*" in *'%{VERSION}'*) cat "$root/installed/version" ;; *'%{RELEASE}'*) cat "$root/installed/release" ;; *) cat "$root/installed/$last" ;; esac ;;
"-qp "*) for a; do last=$a; done; cat "$last" ;;
*) exit 2 ;;
esac
`

// what a release of this tree holds: the product's packages and the libraries of its media relay
var keptPackages = slices.Concat(upgrade.Packages, upgrade.Libraries)

func keptSystem(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(p, s string, mode os.FileMode) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("installed/version", "1.2.3", 0o600)
	write("installed/release", "1", 0o600)
	for _, n := range keptPackages {
		write("installed/"+n, n+" abc\n", 0o600)
		write("var/lib/osbc-upgrade/previous/repo/"+n+".rpm", n+" abc\n", 0o600)
	}
	write("var/lib/osbc-upgrade/previous/manifest.json", "{}", 0o600)
	write("var/lib/osbc-upgrade/previous/manifest.json.sig", "sig", 0o600)
	write("etc/osbc/upgrade-keys/release.pub", "key", 0o644)
	return root
}

// keptCheck runs the function of check-appliance.sh on root, with the user of the test as the trusted one.
func keptCheck(t *testing.T, root string) error {
	t.Helper()
	_, rest, ok := strings.Cut(readFile(t, "check-appliance.sh"), "# ---- the kept release")
	body, _, ok2 := strings.Cut(rest, "# ---- end of the kept release")
	if !ok || !ok2 {
		t.Fatal("check-appliance.sh has no check of the kept release")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "rpm"), []byte(fakeRPM), 0o700); err != nil { //nolint:gosec // a program of the test
		t.Fatal(err)
	}
	script := "set -u\nroot=$1\n#" + body + "\nkept_owner=" + strconv.Itoa(os.Getuid()) + "\nkept_release\n"
	cmd := exec.CommandContext(context.Background(), "sh", "-c", script, "sh", root) //nolint:gosec // G204: the repository's script
	cmd.Env = []string{"PATH=" + bin + ":" + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Logf("%s", out)
	}
	return err
}

func TestADiskWithItsKeptReleasePasses(t *testing.T) {
	if err := keptCheck(t, keptSystem(t)); err != nil {
		t.Error(err)
	}
}

// A development build is 0.0.0 and is never upgraded: there is nothing to go back to.
func TestADevelopmentDiskNeedsNoKeptRelease(t *testing.T) {
	root := keptSystem(t)
	if err := os.WriteFile(filepath.Join(root, "installed/version"), []byte("0.0.0"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "var")); err != nil {
		t.Fatal(err)
	}
	if err := keptCheck(t, root); err != nil {
		t.Error(err)
	}
}

func TestADiskWithoutAGoodKeptReleaseFails(t *testing.T) {
	const prev = "var/lib/osbc-upgrade/previous"
	remove := func(p string) func(string) error {
		return func(root string) error { return os.RemoveAll(filepath.Join(root, p)) }
	}
	mode := func(p string, m os.FileMode) func(string) error {
		return func(root string) error { return os.Chmod(filepath.Join(root, p), m) }
	}
	for name, spoil := range map[string]func(string) error{
		"nothing kept":      remove(prev),
		"no manifest":       remove(prev + "/manifest.json"),
		"no signature":      remove(prev + "/manifest.json.sig"),
		"no key":            remove("etc/osbc/upgrade-keys/release.pub"),
		"a package missing": remove(prev + "/repo/kamailio.rpm"),
		"a library missing": remove(prev + "/repo/spandsp.rpm"),
		"the six of a release before transcoding": func(root string) error {
			for _, n := range upgrade.Libraries {
				if err := os.Remove(filepath.Join(root, prev, "repo", n+".rpm")); err != nil {
					return err
				}
			}
			return nil
		},
		"one package twice and another not at all": func(root string) error {
			return os.WriteFile(filepath.Join(root, prev, "repo/spandsp.rpm"), []byte("osbc abc\n"), 0o600)
		},
		"a package of the system": func(root string) error {
			for _, p := range []string{"installed/bash", prev + "/repo/bash.rpm"} {
				if err := os.WriteFile(filepath.Join(root, p), []byte("bash abc\n"), 0o600); err != nil {
					return err
				}
			}
			return nil
		},
		"no packages":           remove(prev + "/repo"),
		"version not readable":  remove("installed/version"),
		"an open folder":        mode(prev, 0o755),
		"a package others read": mode(prev+"/repo/osbc.rpm", 0o644),
		"a key others write":    mode("etc/osbc/upgrade-keys/release.pub", 0o666),
		"key folder writable":   mode("etc/osbc/upgrade-keys", 0o777),
		"not what is installed": func(root string) error {
			return os.WriteFile(filepath.Join(root, "installed/osbc"), []byte("osbc def\n"), 0o600)
		},
		"a second key": func(root string) error {
			return os.WriteFile(filepath.Join(root, "etc/osbc/upgrade-keys/other.pub"), []byte("key"), 0o600)
		},
		"a hidden file among the keys": func(root string) error {
			return os.WriteFile(filepath.Join(root, "etc/osbc/upgrade-keys/.other"), nil, 0o600)
		},
		"an acceptance by hash, which skips the signature": func(root string) error {
			return os.WriteFile(filepath.Join(root, prev, "accepted-sha256"), []byte("00"), 0o600)
		},
		"a test medium in a release": func(root string) error {
			return os.WriteFile(filepath.Join(root, prev, "manifest.json"), []byte(`{"version":"1.2.3","test" : true}`), 0o600)
		},
		"release not readable": remove("installed/release"),
		"a link": func(root string) error {
			p := filepath.Join(root, prev, "manifest.json")
			if err := os.Rename(p, p+".real"); err != nil {
				return err
			}
			return os.Symlink(p+".real", p)
		},
	} {
		root := keptSystem(t)
		if err := spoil(root); err != nil {
			t.Fatal(name, err)
		}
		if keptCheck(t, root) == nil {
			t.Errorf("%s: the disk passed", name)
		}
	}
}

func TestTheChecksOfADiskAskForTheKeptRelease(t *testing.T) {
	_, onDisk, ok := strings.Cut(readFile(t, "check-appliance.sh"), "\nif [ -n \"$disk\" ]; then\n    echo")
	if !ok || !strings.Contains(onDisk, "\" kept_release\n") {
		t.Error("the checks of a written disk do not ask for the kept release")
	}
}

// The build keeps the release before the disk is checked and labelled, with the code of the installer, and stops before anything is built when the medium of the
// same build is not there.
func TestTheBuildOfTheDiskKeepsTheRelease(t *testing.T) {
	s := readFile(t, "build.sh")
	keep := strings.Index(s, `keep "$keep_kind" "$iso_out/medium" "$work/keys" "$mnt"`)
	label := strings.Index(s, "setfiles -r")
	if keep < 0 || keep > label || keep < strings.Index(s, `tar -C "$mnt" -x`) {
		t.Error("build.sh does not keep the release in the file system, before it is labelled")
	}
	need := strings.Index(s, "medium/manifest.json.sig")
	if need < 0 || need > strings.Index(s, `"$engine" build`) {
		t.Error("build.sh does not ask for the signed medium before it builds")
	}
	for _, want := range []string{`"1|") keep_kind=release`, `"1|1") keep_kind="test"`, "iso_out=${ISO_OUT:-$here/../iso/out}"} {
		if !strings.Contains(s, want) {
			t.Errorf("build.sh lacks %s", want)
		}
	}
}

// The installer has systemd-tmpfiles make the two folders in the new system first; the image's tree may not have them. Their modes are those of tmpfiles.d.
func TestTheBuildOfTheDiskMakesTheFoldersOfTheKeptRelease(t *testing.T) {
	s, tmp := readFile(t, "build.sh"), readFile(t, "../sbc/osbc-tmpfiles.conf")
	keep := strings.Index(s, `keep "$keep_kind"`)
	for dir, mode := range map[string]string{"/var/lib/osbc-upgrade": "0700", "/etc/osbc/upgrade-keys": "0755"} {
		if !strings.Contains(tmp, "d "+dir+" "+mode+" root root -") {
			t.Errorf("tmpfiles.d no longer makes %s with %s", dir, mode)
		}
		if at := strings.Index(s, "install -d -m "+mode+` "$mnt`+dir+`"`); at < 0 || at > keep {
			t.Errorf("build.sh does not make %s before the release is kept", dir)
		}
	}
}

func TestADiskOfATestBuildMayKeepATestMedium(t *testing.T) {
	root := keptSystem(t)
	for p, v := range map[string]string{"installed/release": "0.test", "var/lib/osbc-upgrade/previous/manifest.json": `{"test":true}`} {
		if err := os.WriteFile(filepath.Join(root, p), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := keptCheck(t, root); err != nil {
		t.Error(err)
	}
}

// The key a disk of a release trusts is the one its builder names, never only the one that lies beside the medium.
func TestADiskOfAReleaseTrustsTheNamedKeyOnly(t *testing.T) {
	script := readFile(t, "build.sh")
	_, rest, ok := strings.Cut(script, "# ---- the key of a release")
	body, _, ok2 := strings.Cut(rest, "# ---- end of the key of a release")
	if !ok || !ok2 {
		t.Fatal("build.sh does not compare the key of a release")
	}
	if strings.Index(script, "# ---- end of the key of a release") > strings.Index(script, `"$engine" build`) {
		t.Error("the key is compared after something is built")
	}
	if !strings.Contains(script, `cp "$key_file" "$work/keys/release.pub"`) || !strings.Contains(script, "key_file=$RELEASE_PUB") {
		t.Error("the disk of a release does not get the named key")
	}
	d := t.TempDir()
	for name, v := range map[string]string{"release.pub": "aa\n", "same": "aa\n", "other": "bb\n", "longer": "aa\n\n"} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		kind, pub string
		ok        bool
	}{
		{"release", "same", true}, {"release", "", false}, {"release", "other", false}, {"release", "longer", false}, {"release", "missing", false},
		{"test", "", true}, {"", "", true},
	} {
		run := "set -eu\ndie() { echo \"$*\" >&2; exit 1; }\nkeep_kind=$1\niso_out=$2\n#" + body + "\n"
		cmd := exec.CommandContext(context.Background(), "sh", "-c", run, "sh", c.kind, d) //nolint:gosec // G204: the repository's script
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		if c.pub != "" {
			cmd.Env = append(cmd.Env, "RELEASE_PUB="+filepath.Join(d, c.pub))
		}
		if out, err := cmd.CombinedOutput(); (err == nil) != c.ok {
			t.Errorf("%+v: %v %s", c, err, out)
		}
	}
}
