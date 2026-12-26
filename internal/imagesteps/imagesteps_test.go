// SPDX-License-Identifier: AGPL-3.0-only

package imagesteps

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const root = "../.."

// Everything of packaging/sbc that a host uses is in the package, once, from a file that is there, and with a mode that lets nobody but root change it.
func TestThePackageHoldsEveryFileOfTheSBC(t *testing.T) {
	files, err := Files(root)
	if err != nil {
		t.Fatal(err)
	}
	src, dst := map[string]bool{}, map[string]bool{}
	for _, f := range files {
		if dst[f.Target] || !filepath.IsAbs(f.Target) || filepath.Clean(f.Target) != f.Target {
			t.Errorf("%s: twice, or not a clean path", f.Target)
		}
		src[f.Source], dst[f.Target] = true, true
		if want := map[bool]string{true: "0755", false: "0644"}[strings.HasPrefix(f.Target, "/usr/sbin/") || strings.HasPrefix(f.Target, "/usr/libexec/")]; f.Mode != want {
			t.Errorf("%s has the mode %s, want %s", f.Target, f.Mode, want)
		}
		p := filepath.Join(root, f.Source)
		if bin, ok := strings.CutPrefix(f.Source, "bin/"); ok {
			p = filepath.Join(root, "cmd", bin)
		}
		if f.Source == "kamailio/tm.so" { // built from Kamailio's source by the Kamailio image
			p = filepath.Join(root, "packaging/kamailio/Containerfile")
		}
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: %v", f.Source, err)
		}
	}
	ents, err := os.ReadDir(filepath.Join(root, "packaging/sbc"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if p := "packaging/sbc/" + e.Name(); e.Name() != "Containerfile" && !src[p] {
			t.Errorf("%s is not in the package: a host would not have it", p)
		}
	}
	ents, err = os.ReadDir(filepath.Join(root, "packaging/licenses"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !src["packaging/licenses/"+e.Name()] {
			t.Errorf("the license text %s is not in the package", e.Name())
		}
	}
}

// The programs that are built are the programs of the package. The installer erases disks: it is built for the ISO alone and must never be on an SBC.
func TestTheProgramsBuiltAreTheProgramsPackaged(t *testing.T) {
	c, err := os.ReadFile(filepath.Join(root, "packaging/sbc/Containerfile"))
	if err != nil {
		t.Fatal(err)
	}
	var built, packaged []string
	for _, m := range regexp.MustCompile(`\./cmd/(osbc-[a-z0-9-]+)`).FindAllStringSubmatch(string(c), -1) {
		built = append(built, m[1])
	}
	files, err := Files(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if b, ok := strings.CutPrefix(f.Source, "bin/"); ok {
			packaged = append(packaged, b)
		}
	}
	if slices.Contains(packaged, "osbc-installer") {
		t.Error("the installer is in the package")
	}
	if i := slices.Index(built, "osbc-installer"); i < 0 {
		t.Error("the installer is not built")
	} else {
		built = slices.Delete(built, i, i+1)
	}
	slices.Sort(built)
	slices.Sort(packaged)
	if len(built) == 0 || !slices.Equal(built, packaged) {
		t.Errorf("built %v\npackaged %v", built, packaged)
	}
}

// A unit is enabled only if the package (or the package chrony) has it, and never one that belongs to a configured node.
func TestTheEnabledUnitsAreInThePackage(t *testing.T) {
	files, err := Files(root)
	if err != nil {
		t.Fatal(err)
	}
	units, err := Enabled(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range units {
		if u != "chronyd.service" && !slices.ContainsFunc(files, func(f File) bool { return f.Target == "/usr/lib/systemd/system/"+u }) {
			t.Errorf("%s is enabled and not in the package", u)
		}
		if u == "osbc-api.service" || u == "osbc-ha.service" {
			t.Errorf("%s is enabled in the image", u)
		}
	}
}

// The package leaves alone what a running host has: it opens no file that osbc-apply wrote, restarts nothing, and a user that is there is not made again.
func TestTheScriptsOfThePackageAreSafeOnARunningHost(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(filepath.Join(root, "packaging/osbc", f)) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	settle, spec := read("osbc-settle"), read("osbc.spec")
	if i := strings.Index(spec, "\n%preun\nif [ \"$1\" -eq 0 ]; then\n"); i < 0 {
		t.Error("the services are stopped at more than the removal")
	} else {
		spec = spec[:i] + spec[i+strings.Index(spec[i:], "\nfi\n"):] // what runs only when the package is removed
	}
	for _, bad := range []string{"systemctl restart", "systemctl start", "systemctl stop", "--now", "chown -R", "chmod -R"} {
		if strings.Contains(settle, bad) || strings.Contains(spec, bad) {
			t.Errorf("a script of the package has %q", bad)
		}
	}
	for _, l := range strings.Split(spec, "\n") {
		if (strings.Contains(l, "useradd ") || strings.Contains(l, "groupadd ")) && !strings.HasPrefix(l, "getent ") {
			t.Errorf("a user or group is made without looking for it: %s", l)
		}
	}
	if !strings.Contains(spec, "\n%posttrans\n/usr/libexec/osbc-settle\n") {
		t.Error("the ownership must be set after every other package of the transaction")
	}
}
