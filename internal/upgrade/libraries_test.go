// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// withLibraries is a release whose relay transcodes: the six packages and the libraries, at one version.
func withLibraries(osbc, kamailio, relay, libs string) map[string]string {
	v := release(osbc, kamailio, relay)
	for _, n := range Libraries {
		v[n] = libs
	}
	return v
}

// transcoding is a medium that carries the libraries, on a host that runs a release without them.
func transcoding(t *testing.T) *host {
	t.Helper()
	h := newHost(t)
	h.iso.carry(t, withLibraries("2.1.0-1", "6.1.5-1", "26.3.1.5-1", "2.0-1"))
	h.needs = Libraries
	return h
}

// runs makes the host one that runs, and keeps, a release with the libraries at the version given.
func (h *host) runs(t *testing.T, versions map[string]string) {
	t.Helper()
	old := &rig{root: t.TempDir(), pub: h.iso.pub, priv: h.iso.priv}
	old.m = Manifest{Format: 1, Product: "osbc", Version: "2.0.0", MinFrom: "1.0.0", Arch: "x86_64", Released: "2026-06-01"}
	old.carry(t, versions)
	if err := os.RemoveAll(filepath.Join(h.stage, "previous")); err != nil {
		t.Fatal(err)
	}
	if _, err := Stage(old.root, []ed25519.PublicKey{h.iso.pub}, filepath.Join(h.stage, "previous")); err != nil {
		t.Fatal(err)
	}
	h.installed = versions
}

func (h *host) command(start string) string {
	if i := h.idx(start); i >= 0 {
		return h.log[i]
	}
	return ""
}

func TestAnUpgradeFromAReleaseWithoutTheLibrariesInstallsThem(t *testing.T) {
	h := transcoding(t)
	if err := h.apply(); err != nil {
		t.Fatal(err, h.log)
	}
	for _, n := range Libraries {
		if h.installed[n] != "2.0-1" {
			t.Errorf("%s is %q", n, h.installed[n])
		}
		// dnf is not asked to upgrade what is not there: it comes because the relay requires it
		if strings.Contains(h.command("dnf upgrade"), " "+n) {
			t.Errorf("%s is named: %s", n, h.command("dnf upgrade"))
		}
	}
	// the release that is kept to go back to holds them, so the next upgrade moves them and a repair can put them back
	prev, err := openPrevious(h.stage, h.keys())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := nevras(prev.Files); err != nil || len(got) != len(Packages)+len(Libraries) {
		t.Errorf("%v %v", got, err)
	}
	if !h.auditHas("osbc-ffmpeg-libs 2.0-1") {
		t.Errorf("not on record: %v", h.audits)
	}
}

// The earlier release has no use for the libraries: they stay, the six go back, and the node takes calls again. A later upgrade works.
func TestTheWayBackToAReleaseWithoutTheLibraries(t *testing.T) {
	h := transcoding(t)
	h.healthy = []bool{false, true}
	if err := h.apply(); err == nil || !h.auditHas("rollback-done") || h.resumed != 1 {
		t.Fatalf("%v %v", err, h.log)
	}
	for _, n := range Libraries {
		if strings.Contains(h.command("dnf distro-sync"), " "+n) {
			t.Errorf("%s is named for the way back: %s", n, h.command("dnf distro-sync"))
		}
	}
	for n, v := range release("2.0.0-1", "6.1.4-1", "26.3.1.4-1") {
		if h.installed[n] != v {
			t.Errorf("%s is %s", n, h.installed[n])
		}
	}
	// again, with a medium whose libraries are newer than the ones that were left behind
	h.iso.carry(t, withLibraries("2.1.0-1", "6.1.5-1", "26.3.1.5-1", "2.1-1"))
	h.healthy, h.log = []bool{true}, nil
	if err := h.apply(); err != nil {
		t.Fatal(err, h.log)
	}
	if h.installed["spandsp"] != "2.1-1" || h.installed["libtiff"] != "2.1-1" {
		t.Errorf("the libraries that were left behind did not move: %v", h.installed)
	}
}

// A fix of a library reaches an installed node, also when the relay does not require the newer one, and the way back takes the earlier one again.
func TestANewerLibraryReachesTheNodeAndGoesBack(t *testing.T) {
	setup := func() *host {
		h := newHost(t)
		h.runs(t, withLibraries("2.0.0-1", "6.1.4-1", "26.3.1.4-1", "2.0-1"))
		h.iso.carry(t, withLibraries("2.1.0-1", "6.1.5-1", "26.3.1.5-1", "2.0-2"))
		return h
	}
	h := setup()
	if err := h.apply(); err != nil {
		t.Fatal(err, h.log)
	}
	for _, n := range Libraries {
		if h.installed[n] != "2.0-2" {
			t.Errorf("%s is %q", n, h.installed[n])
		}
	}
	h = setup()
	h.healthy = []bool{false, true}
	if err := h.apply(); err == nil || !h.auditHas("rollback-done") {
		t.Fatalf("%v %v", err, h.log)
	}
	for _, n := range Libraries {
		if h.installed[n] != "2.0-1" {
			t.Errorf("after the way back %s is %q", n, h.installed[n])
		}
	}
	h = setup()
	h.skip = "libtiff"
	if err := h.apply(); err == nil || !h.auditHas("rollback-done") {
		t.Errorf("a library that did not move: %v %v", err, h.log)
	}
}

// A run of the tool of an earlier release moves the six packages alone: the kept release then holds newer libraries than the host has. That does not refuse the next
// upgrade: it moves the libraries, and its way back takes those of the kept release.
func TestLibrariesAtOtherVersionsThanTheKeptReleaseDoNotRefuse(t *testing.T) {
	setup := func() *host {
		h := newHost(t)
		h.runs(t, withLibraries("2.0.0-1", "6.1.4-1", "26.3.1.4-1", "2.0-2"))
		h.iso.carry(t, withLibraries("2.1.0-1", "6.1.5-1", "26.3.1.5-1", "2.0-3"))
		for _, n := range Libraries {
			h.installed[n] = "2.0-1"
		}
		return h
	}
	h := setup()
	if err := h.apply(); err != nil {
		t.Fatal(err, h.log)
	}
	if h.installed["spandsp"] != "2.0-3" {
		t.Errorf("%v", h.installed)
	}
	h = setup()
	h.healthy = []bool{false, true}
	if err := h.apply(); err == nil || !h.auditHas("rollback-done") || h.installed["spandsp"] != "2.0-2" {
		t.Errorf("%v %v %v", err, h.installed, h.log)
	}
}

func TestALibraryOfTheKeptReleaseThatIsNotInstalledRefuses(t *testing.T) {
	h := newHost(t)
	h.runs(t, withLibraries("2.0.0-1", "6.1.4-1", "26.3.1.4-1", "2.0-1"))
	h.iso.carry(t, withLibraries("2.1.0-1", "6.1.5-1", "26.3.1.5-1", "2.0-1"))
	delete(h.installed, "spandsp")
	if err := h.apply(); err == nil || h.idx("quiesce") >= 0 {
		t.Errorf("%v %v", err, h.log)
	}
}

// A library left by a way back, or of a release that was built with a newer one, can be newer than the medium's: an upgrade does not lower it, so it is synced.
func TestALibraryThatIsNewerThanTheMediumsIsLowered(t *testing.T) {
	setup := func() *host {
		h := transcoding(t)
		for _, n := range Libraries {
			h.installed[n] = "3.0-1"
		}
		return h
	}
	h := setup()
	if err := h.apply(); err != nil {
		t.Fatal(err, h.log)
	}
	for _, n := range Libraries {
		if h.installed[n] != "2.0-1" {
			t.Errorf("%s is %q", n, h.installed[n])
		}
	}
	sync := h.command("dnf distro-sync")
	if !strings.Contains(sync, " spandsp") || strings.Contains(sync, " osbc ") || strings.Contains(sync, " ngcp-rtpengine") {
		t.Errorf("only the libraries are synced: %q", sync)
	}
	h = setup()
	h.fail["dnf distro-sync"] = errors.New("no")
	if err := h.apply(); err == nil || h.idx("check") >= 0 {
		t.Errorf("%v %v", err, h.log)
	}
}

// Some of the libraries are of no release: the transaction could not install the relay, and it is found before the node is touched.
func TestAMediumOrKeptReleaseWithSomeOfTheLibrariesIsRefused(t *testing.T) {
	for _, n := range Libraries {
		some := withLibraries("2.1.0-1", "6.1.5-1", "26.3.1.5-1", "2.0-1")
		delete(some, n)
		h := transcoding(t)
		h.iso.carry(t, some)
		if err := h.apply(); err == nil || h.idx("quiesce") >= 0 {
			t.Errorf("a medium without %s: %v", n, err)
		}
		some = withLibraries("2.0.0-1", "6.1.4-1", "26.3.1.4-1", "2.0-1")
		delete(some, n)
		h = transcoding(t)
		h.runs(t, some)
		if err := h.apply(); err == nil || h.idx("quiesce") >= 0 {
			t.Errorf("a kept release without %s: %v", n, err)
		}
	}
}

// A library left by an earlier try can have empty files (a power loss) and the version of the medium: the transaction then does nothing with it.
func TestDamagedLibrariesAreInstalledAgainFromTheMedium(t *testing.T) {
	h := transcoding(t)
	h.emptyLibs = true
	if err := h.apply(); err != nil {
		t.Fatal(err, h.log)
	}
	if len(h.reinstalled) != len(Libraries) || h.idx("reinstall") > h.idx("check") {
		t.Errorf("%v %v", h.reinstalled, h.log)
	}
	for _, p := range h.reinstalled {
		if !strings.HasPrefix(p, filepath.Join(h.stage, stagingDir, RepoDir)+"/") {
			t.Errorf("%s is not of the staged medium", p)
		}
	}
	h = transcoding(t)
	h.emptyLibs = true
	env := h.env()
	env.Reinstall = func([]string) error { return nil } // it says it did, and the files are as empty as before
	if err := Apply(h.iso.root, h.keys(), "2.0.0", "x86_64", env); err == nil || !h.auditHas("rollback-done") {
		t.Errorf("still damaged: %v %v", err, h.log)
	}
	h = transcoding(t)
	h.fail["reinstall"], h.emptyLibs = errors.New("no"), true
	if err := h.apply(); err == nil || !h.auditHas("rollback-done") {
		t.Errorf("not installed again: %v %v", err, h.log)
	}
}

// What a repair looks at is what it can put back: a library that the kept release does not hold must not keep the services down for ever.
func TestARepairLooksAtThePackagesOfTheKeptRelease(t *testing.T) {
	for name, c := range map[string]struct {
		kept bool
		want int
	}{"without": {false, len(Packages)}, "with": {true, len(Packages) + len(Libraries)}} {
		h := transcoding(t)
		if c.kept {
			h.runs(t, withLibraries("2.0.0-1", "6.1.4-1", "26.3.1.4-1", "2.0-1"))
		}
		if !h.applyCrashing("dnf upgrade") {
			t.Fatal("no crash")
		}
		h.damaged, h.checked = true, nil
		if again, err := Repair(h.keys(), h.env()); err != nil || !again {
			t.Fatal(name, again, err)
		}
		if len(h.reinstalled) != c.want {
			t.Errorf("%s: %v", name, h.reinstalled)
		}
		for _, names := range h.checked {
			if len(names) != c.want || slices.Contains(names, "libtiff") != c.kept {
				t.Errorf("%s: looked at %v", name, names)
			}
		}
	}
}

// The libraries are read from the files of a repository; their headers for builds are not among them.
func TestTheNamesOfLibrariesAreReadFromTheirFiles(t *testing.T) {
	for in, want := range map[string]string{
		"osbc-ffmpeg-libs-7.1.6-1.el9.x86_64.rpm":  "osbc-ffmpeg-libs",
		"libjpeg-turbo-2.0.90-7.el9.x86_64.rpm":    "libjpeg-turbo",
		"jbigkit-libs-2.1-23.el9.x86_64.rpm":       "jbigkit-libs",
		"spandsp-0.0.6-13.el9.x86_64.rpm":          "spandsp",
		"spandsp-devel-0.0.6-13.el9.x86_64.rpm":    "",
		"osbc-ffmpeg-devel-7.1.6-1.el9.x86_64.rpm": "",
		"libtiff-devel-4.4.0-18.el9.x86_64.rpm":    "",
	} {
		if n, _, _ := parseRPMName(in); n != want {
			t.Errorf("%s: %q, want %q", in, n, want)
		}
	}
}

// The set is what the relay needs beyond an image of a release without transcoding, and the medium and its build hold exactly it.
func TestTheLibrariesAreOnTheInstallMedium(t *testing.T) {
	want := []string{"bcg729", "jbigkit-libs", "libjpeg-turbo", "libtiff", "libwebp", "osbc-ffmpeg-libs", "spandsp"}
	got := slices.Clone(Libraries)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	read := func(p string) string {
		b, err := os.ReadFile("../../packaging/" + p) //nolint:gosec // fixed names of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	lock, iso := read("rpms.lock"), read("iso/Containerfile")
	for _, n := range Libraries {
		if n == "osbc-ffmpeg-libs" { // ours: not of the snapshot
			if !strings.Contains(iso, "/in/osbc-ffmpeg-libs-[0-9]*.rpm") {
				t.Errorf("the medium lacks %s", n)
			}
			continue
		}
		if !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(n) + `-[0-9]`).MatchString(lock) {
			t.Errorf("%s is not in rpms.lock", n)
		}
		if !regexp.MustCompile(`for p in [^;]* ` + regexp.QuoteMeta(n) + `[ ;]`).MatchString(iso) {
			t.Errorf("the medium lacks %s", n)
		}
	}
	if !strings.Contains(iso, `-eq `+strconv.Itoa(len(Packages)+len(Libraries))+` ]`) {
		t.Error("the build of the medium does not count its packages")
	}
	// "osbc-*.rpm" would take the codec libraries for the package osbc
	if build := read("iso/build.sh"); !strings.Contains(build, "echo osbc-[0-9]*.rpm") {
		t.Error("iso/build.sh does not tell the package osbc from the other packages whose names begin so")
	}
}

// The tool of an earlier release names the six packages alone. The relay requires each library at least at the version it was built with, which is the medium's, so
// that tool moves them too.
func TestTheRelayRequiresTheLibrariesAtTheVersionsItWasBuiltWith(t *testing.T) {
	spec, err := os.ReadFile("../../packaging/rtpengine/rtpengine.spec")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range Libraries {
		want := "\nRequires:       " + n + "%{?_isa} >= %(rpm -q --qf '%%{VERSION}-%%{RELEASE}' " + n + ")\n"
		if !strings.Contains(string(spec), want) {
			t.Errorf("the relay does not require %s at its version", n)
		}
	}
	current, err := os.ReadFile("../../packaging/rtpengine/rpm-current.sh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(current), `"${here}/../rpms.lock"`) != 2 {
		t.Error("a relay built with other libraries is taken for current")
	}
}
