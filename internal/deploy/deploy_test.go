// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func files() render.Files {
	return render.Files{
		"kamailio.cfg":       "cfg\n",
		"routes.cfg":         "routes\n",
		"osbc-egress.js":     "js\n",
		"kamailio.sysconfig": "SHM_MEMORY=256\n",
		"osbc-dns.sh":        "dns\n",
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallWritesEveryFileWhereTheServiceReadsIt(t *testing.T) {
	root := t.TempDir()
	changed, err := Install(root, files())
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 5 {
		t.Errorf("changed = %v, want all five", changed)
	}
	want := map[string]string{
		"etc/kamailio/kamailio.cfg":   "cfg\n",
		"etc/kamailio/routes.cfg":     "routes\n",
		"etc/kamailio/osbc-egress.js": "js\n",
		"etc/kamailio/osbc-dns.sh":    "dns\n",
		"etc/sysconfig/kamailio":      "SHM_MEMORY=256\n",
	}
	for p, c := range want {
		if got := read(t, filepath.Join(root, p)); got != c {
			t.Errorf("%s = %q, want %q", p, got, c)
		}
		fi, err := os.Stat(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Errorf("%s mode = %v, want 0644 whatever the umask", p, fi.Mode().Perm())
		}
	}
}

func TestInstallIsIdempotentAndReportsOnlyWhatChanged(t *testing.T) {
	root := t.TempDir()
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	changed, err := Install(root, files())
	if err != nil || len(changed) != 0 {
		t.Fatalf("second install changed %v, err %v", changed, err)
	}
	f := files()
	f["routes.cfg"] = "routes v2\n"
	changed, err = Install(root, f)
	if err != nil || len(changed) != 1 || changed[0] != "routes.cfg" {
		t.Fatalf("changed = %v, err %v, want only routes.cfg", changed, err)
	}
}

func TestInstallRemovesAStaleResolverScript(t *testing.T) {
	root := t.TempDir()
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	f := files()
	delete(f, "osbc-dns.sh") // the configuration no longer has a host name
	changed, err := Install(root, f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/kamailio/osbc-dns.sh")); !os.IsNotExist(err) {
		t.Errorf("stale osbc-dns.sh still present: %v", err)
	}
	found := false
	for _, c := range changed {
		found = found || c == "osbc-dns.sh"
	}
	if !found {
		t.Errorf("removal not reported: %v", changed)
	}
}

func TestInstallRefusesAnUnknownFileAndWritesNothing(t *testing.T) {
	root := t.TempDir()
	f := files()
	f["../../etc/passwd"] = "x"
	if _, err := Install(root, f); err == nil {
		t.Fatal("an unknown file name was accepted")
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("something was written: %v", entries)
	}
}

func TestInstallRefusesAMissingCoreFile(t *testing.T) {
	root := t.TempDir()
	f := files()
	delete(f, "routes.cfg")
	if _, err := Install(root, f); err == nil {
		t.Fatal("an incomplete set was installed")
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("something was written: %v", entries)
	}
}

func TestAFailureChangesNoFile(t *testing.T) {
	root := t.TempDir()
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	// Make the sysconfig directory impossible to use: a file where the directory belongs.
	if err := os.RemoveAll(filepath.Join(root, "etc/sysconfig")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/sysconfig"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := files()
	f["kamailio.cfg"] = "cfg v2\n"
	if _, err := Install(root, f); err == nil {
		t.Fatal("expected an error")
	}
	if got := read(t, filepath.Join(root, "etc/kamailio/kamailio.cfg")); got != "cfg\n" {
		t.Errorf("kamailio.cfg changed to %q although the install failed", got)
	}
	entries, _ := os.ReadDir(filepath.Join(root, "etc/kamailio"))
	for _, e := range entries {
		if strings.Contains(e.Name(), "tmp") {
			t.Errorf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestInstallReplacesASymlinkInsteadOfFollowingIt(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/kamailio"), 0o755); err != nil { //nolint:gosec // test dir
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(root, "etc/kamailio/kamailio.cfg")); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	if got := read(t, victim); got != "keep" {
		t.Errorf("the symlink target was overwritten: %q", got)
	}
	if got := read(t, filepath.Join(root, "etc/kamailio/kamailio.cfg")); got != "cfg\n" {
		t.Errorf("kamailio.cfg = %q", got)
	}
}

func TestInstallRefusesARootThatIsNotADirectory(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(f, files()); err == nil {
		t.Fatal("a file was accepted as the root")
	}
	if _, err := Install("", files()); err == nil {
		t.Fatal("an empty root was accepted")
	}
}

func TestTheTLSProfilesAreInstalledWhereKamailioReadsThemAndAreOptional(t *testing.T) {
	if "/"+targets["tls.cfg"].path != render.TLSConfigPath {
		t.Errorf("the TLS profiles install at %s but kamailio.cfg loads %s", targets["tls.cfg"].path, render.TLSConfigPath)
	}
	if !targets["tls.cfg"].optional {
		t.Error("tls.cfg must be optional: a configuration without TLS does not produce it")
	}
	root := t.TempDir()
	f := files()
	f["tls.cfg"] = "tls\n"
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(root, "etc/kamailio/tls.cfg")); got != "tls\n" {
		t.Errorf("tls.cfg = %q", got)
	}
	delete(f, "tls.cfg") // TLS switched off: the old profiles are removed with the rest
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/kamailio/tls.cfg")); err == nil {
		t.Error("tls.cfg is still installed after TLS was switched off")
	}
}

func TestInstallPathsMatchThePathsTheConfigurationNames(t *testing.T) {
	if "/"+targets["osbc-egress.js"].path != render.EgressJSPath {
		t.Errorf("egress checker installs at %s but kamailio.cfg loads %s", targets["osbc-egress.js"].path, render.EgressJSPath)
	}
	if "/"+targets["routes.dbtext"].path != render.RoutesTablePath {
		t.Errorf("route table installs at %s but kamailio.cfg reads %s", targets["routes.dbtext"].path, render.RoutesTablePath)
	}
	if "/"+targets["rtpengine.conf"].path != render.RTPEngineConfPath {
		t.Errorf("relay config installs at %s but the service reads %s", targets["rtpengine.conf"].path, render.RTPEngineConfPath)
	}
	if "/"+targets["osbc-dns.json"].path != render.DNSNamesPath {
		t.Errorf("resolver installs at %s but kamailio.cfg runs %s", targets["osbc-dns.json"].path, render.DNSNamesPath)
	}
}

func TestEverythingTheRendererProducesCanBeInstalled(t *testing.T) {
	c := config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1"}},
		Trunks:    []config.Trunk{{Name: "pbx", Host: "pbx.example.com", Port: 5060, Transport: "udp"}},
		Routes:    []config.Route{{Name: "r", Prefix: "1", Trunk: "pbx"}},
	}
	f, err := render.Kamailio(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Install(t.TempDir(), f); err != nil {
		t.Fatalf("renderer output is not installable: %v", err)
	}
}

func installV1(t *testing.T, root string) {
	t.Helper()
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
}

func v2() render.Files {
	f := files()
	for k := range f {
		f[k] = "v2 " + f[k]
	}
	return f
}

func leftovers(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), ".osbc-") {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func TestEveryTargetIsInstalled(t *testing.T) {
	// The order is derived from the table, so a target added to it can never be checked but not written.
	got := order()
	if len(got) != len(targets) || got[len(got)-1] != "kamailio.cfg" {
		t.Fatalf("order = %v", got)
	}
	seen := map[string]bool{}
	for _, n := range got {
		if _, ok := targets[n]; !ok || seen[n] {
			t.Errorf("order has %q: unknown or twice", n)
		}
		seen[n] = true
	}
}

func TestAFailedRenameRestoresEveryFileAlreadyReplaced(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	calls := 0
	real := rename
	rename = func(a, b string) error {
		calls++
		if calls == 4 { // the fourth file: three are already replaced
			return errors.New("injected rename failure")
		}
		return real(a, b)
	}
	t.Cleanup(func() { rename = real })
	if _, err := Install(root, v2()); err == nil {
		t.Fatal("expected an error")
	}
	for name, tg := range targets {
		if _, ok := files()[name]; !ok {
			continue // an optional target this fixture does not produce
		}
		if got := read(t, filepath.Join(root, tg.path)); got != files()[name] {
			t.Errorf("%s = %q after the failed install, want the old content", name, got)
		}
	}
	if l := leftovers(t, root); len(l) != 0 {
		t.Errorf("left behind: %v", l)
	}
}

func TestAFailedRenameOfANewInstallRemovesTheFilesAlreadyWritten(t *testing.T) {
	root := t.TempDir()
	calls := 0
	real := rename
	rename = func(a, b string) error {
		calls++
		if calls == 3 {
			return errors.New("injected rename failure")
		}
		return real(a, b)
	}
	t.Cleanup(func() { rename = real })
	if _, err := Install(root, files()); err == nil {
		t.Fatal("expected an error")
	}
	for _, tg := range targets {
		if _, err := os.Lstat(filepath.Join(root, tg.path)); !os.IsNotExist(err) {
			t.Errorf("%s exists after a failed first install", tg.path)
		}
	}
	if l := leftovers(t, root); len(l) != 0 {
		t.Errorf("left behind: %v", l)
	}
}

func TestInstallReplacesAFileThatIsNotOwnedByTheInstaller(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	real := fileUID
	fileUID = func() int { return os.Geteuid() + 1 } // as if the service user owned the files
	t.Cleanup(func() { fileUID = real })
	changed, err := Install(root, files())
	if err != nil || len(changed) != 5 {
		t.Fatalf("changed %v, err %v: files owned by someone else must be replaced", changed, err)
	}
}

func TestInstallRefusesASymlinkedOrWritableDirectory(t *testing.T) {
	root := t.TempDir()
	elsewhere := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "etc"), 0o755); err != nil { //nolint:gosec // test dir
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(root, "etc/kamailio")); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(root, files()); err == nil {
		t.Fatal("a symlinked etc/kamailio was followed")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("wrote through the symlink: %v", entries)
	}

	root2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root2, "etc/kamailio"), 0o755); err != nil { //nolint:gosec // test dir
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root2, "etc/kamailio"), 0o777); err != nil { //nolint:gosec // the case under test
		t.Fatal(err)
	}
	if _, err := Install(root2, files()); err == nil {
		t.Fatal("a world-writable etc/kamailio was accepted")
	}
}

func TestCreatedDirectoriesAreReadableWhateverTheUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	root := t.TempDir()
	installV1(t, root)
	for _, d := range []string{"etc", "etc/kamailio", "etc/sysconfig"} {
		fi, err := os.Stat(filepath.Join(root, d))
		if err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v, want 0755", d, fi, err)
		}
	}
}

func TestAFailureRemovesTheDirectoriesItCreated(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "etc"), 0o755); err != nil { //nolint:gosec // test dir
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/sysconfig"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(root, files()); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := os.Lstat(filepath.Join(root, "etc/kamailio")); !os.IsNotExist(err) {
		t.Errorf("etc/kamailio was created and left behind: %v", err)
	}
}

func TestOldTemporaryFilesAreSweptButFreshOnesKept(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	dir := filepath.Join(root, "etc/kamailio")
	old, fresh := filepath.Join(dir, ".osbc-tmp-old"), filepath.Join(dir, ".osbc-tmp-fresh")
	for _, p := range []string{old, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(root, v2()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Errorf("an interrupted run's temporary file was not swept: %v", err)
	}
	if _, err := os.Lstat(fresh); err != nil {
		t.Errorf("a recent temporary file (maybe a concurrent run's) was removed: %v", err)
	}
}

func TestAStaleResolverThatCannotBeRemovedFailsBeforeAnythingChanges(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	p := filepath.Join(root, "etc/kamailio/osbc-dns.sh")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p, "sub"), 0o755); err != nil { //nolint:gosec // test dir
		t.Fatal(err)
	}
	f := v2()
	delete(f, "osbc-dns.sh")
	if _, err := Install(root, f); err == nil {
		t.Fatal("expected an error")
	}
	if got := read(t, filepath.Join(root, "etc/kamailio/kamailio.cfg")); got != "cfg\n" {
		t.Errorf("kamailio.cfg changed to %q although the install failed", got)
	}
}

func failNthRename(t *testing.T, n int) {
	t.Helper()
	calls := 0
	real := rename
	rename = func(a, b string) error {
		calls++
		if calls == n {
			return errors.New("injected rename failure")
		}
		return real(a, b)
	}
	t.Cleanup(func() { rename = real })
}

func TestRollbackRestoresASymlinkThatWasMovedAside(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	target := filepath.Join(t.TempDir(), "real-routes")
	if err := os.WriteFile(target, []byte("linked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "etc/kamailio/routes.cfg")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	failNthRename(t, 5) // kamailio.cfg, the last
	if _, err := Install(root, v2()); err == nil {
		t.Fatal("expected an error")
	}
	if dest, err := os.Readlink(p); err != nil || dest != target {
		t.Errorf("the symlink was not restored: %q %v", dest, err)
	}
	if l := leftovers(t, root); len(l) != 0 {
		t.Errorf("left behind: %v", l)
	}
}

func TestTheResolverIsUntouchedWhenTheRunFailsBeforeTheRemoval(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	f := v2()
	delete(f, "osbc-dns.sh")
	failNthRename(t, 4) // kamailio.cfg, the last of the four replaced files
	if _, err := Install(root, f); err == nil {
		t.Fatal("expected an error")
	}
	if got := read(t, filepath.Join(root, "etc/kamailio/osbc-dns.sh")); got != "dns\n" {
		t.Errorf("osbc-dns.sh = %q after the rollback, want the old script", got)
	}
	if got := read(t, filepath.Join(root, "etc/kamailio/kamailio.cfg")); got != "cfg\n" {
		t.Errorf("kamailio.cfg = %q", got)
	}
	if l := leftovers(t, root); len(l) != 0 {
		t.Errorf("left behind: %v", l)
	}
}

func TestAnOldFileIsNeverDeletedWhenItCannotBePutBack(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	failNthRename(t, 5)
	realRestore := restore
	restore = func(a, b string) error { return errors.New("injected restore failure") }
	t.Cleanup(func() { restore = realRestore })
	_, err := Install(root, v2())
	if err == nil || !strings.Contains(err.Error(), ".osbc-prev-") {
		t.Fatalf("the error must say where the old files are kept: %v", err)
	}
	// Every old file is still on disk under its backup name.
	kept := leftovers(t, root)
	var prev int
	for _, p := range kept {
		if strings.Contains(p, ".osbc-prev-") {
			prev++
		}
	}
	if prev != 5 {
		t.Errorf("kept %d backups, want 5 (one per installed file): %v", prev, kept)
	}
}

func TestInstallRefusesADirectoryOwnedBySomeoneElse(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	real := dirUID
	dirUID = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { dirUID = real })
	if _, err := Install(root, v2()); err == nil {
		t.Fatal("a directory the service user could own was accepted")
	}
}

func TestSweepLeavesBackupsAloneWhateverTheirAge(t *testing.T) {
	// A hard-link backup carries the old file's modification time, so age says nothing about it.
	root := t.TempDir()
	installV1(t, root)
	prev := filepath.Join(root, "etc/kamailio/.osbc-prev-routes.cfg")
	if err := os.WriteFile(prev, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-90 * 24 * time.Hour)
	if err := os.Chtimes(prev, past, past); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(prev); err != nil {
		t.Errorf("a backup was swept: %v", err)
	}
}

func TestAKeptBackupIsNeverOverwrittenByTheNextRun(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	prev := filepath.Join(root, "etc/kamailio/.osbc-prev-routes.cfg")
	if err := os.WriteFile(prev, []byte("the only copy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Install(root, v2())
	if err == nil || !strings.Contains(err.Error(), ".osbc-prev-routes.cfg") {
		t.Fatalf("expected an error naming the kept backup: %v", err)
	}
	if got := read(t, prev); got != "the only copy\n" {
		t.Errorf("the backup was changed: %q", got)
	}
	if got := read(t, filepath.Join(root, "etc/kamailio/kamailio.cfg")); got != "cfg\n" {
		t.Errorf("kamailio.cfg = %q: nothing may change when the run is refused", got)
	}
}

func TestABackupThatIsStillTheInstalledFileDoesNotBlockTheNextRun(t *testing.T) {
	// A run killed after it set the old file aside but before it replaced it leaves a second name for it.
	root := t.TempDir()
	installV1(t, root)
	dest := filepath.Join(root, "etc/kamailio/routes.cfg")
	if err := os.Link(dest, filepath.Join(root, "etc/kamailio/.osbc-prev-routes.cfg")); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(root, v2()); err != nil {
		t.Fatal(err)
	}
	if l := leftovers(t, root); len(l) != 0 {
		t.Errorf("left behind: %v", l)
	}
}

func TestAResolverIsRemovedOnlyAfterTheNewMainConfigIsInPlace(t *testing.T) {
	root := t.TempDir()
	installV1(t, root)
	f := v2()
	delete(f, "osbc-dns.sh")
	dns := filepath.Join(root, "etc/kamailio/osbc-dns.sh")
	real := rename
	rename = func(a, b string) error {
		if strings.HasSuffix(b, "/kamailio.cfg") {
			if _, err := os.Lstat(dns); err != nil {
				t.Errorf("the old kamailio.cfg lost its resolver script before the new one was installed: %v", err)
			}
		}
		return real(a, b)
	}
	t.Cleanup(func() { rename = real })
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dns); !os.IsNotExist(err) {
		t.Errorf("the resolver script was not removed: %v", err)
	}
}

func TestInstalledReadsBackWhatInstallWrote(t *testing.T) {
	root := t.TempDir()
	if got, err := Installed(root); err != nil || len(got) != 0 {
		t.Fatalf("an empty root: %v %v", got, err)
	}
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	got, err := Installed(root)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range files() {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	// what Installed returns is what Install accepts: putting it back changes nothing
	if changed, err := Install(root, got); err != nil || len(changed) != 0 {
		t.Errorf("reinstalling what was read back: %v %v", changed, err)
	}
}

func TestInstalledSkipsALinkAndAFileThatIsNotOurs(t *testing.T) {
	root := t.TempDir()
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "etc/kamailio/routes.cfg")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", p); err != nil {
		t.Fatal(err)
	}
	got, err := Installed(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["routes.cfg"]; ok {
		t.Error("a symlink in place of a generated file was followed and read")
	}
	if _, ok := got["kamailio.cfg"]; !ok {
		t.Error("the other files are missing")
	}
}

func TestRestorePutsBackExactlyWhatSnapshotSawEvenAnIncompleteSet(t *testing.T) {
	root := t.TempDir()
	// the state of a fresh machine: the package's own kamailio.cfg and sysconfig, nothing else of ours
	for p, c := range map[string]string{"etc/kamailio/kamailio.cfg": "package default\n", "etc/sysconfig/kamailio": "SHM_MEMORY=64\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil { //nolint:gosec // like a distribution's /etc
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(c), 0o644); err != nil { //nolint:gosec // like a distribution's files
			t.Fatal(err)
		}
	}
	snap, err := Snapshot(root)
	if err != nil || len(snap) != 2 {
		t.Fatalf("%v %v", snap, err)
	}
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	if err := Restore(root, snap); err != nil {
		t.Fatal(err)
	}
	if got, _ := Installed(root); len(got) != 2 || got["kamailio.cfg"] != "package default\n" || got["kamailio.sysconfig"] != "SHM_MEMORY=64\n" {
		t.Errorf("after the restore: %v", got)
	}
	for _, gone := range []string{"etc/kamailio/routes.cfg", "etc/kamailio/osbc-egress.js", "etc/kamailio/osbc-dns.sh"} {
		if _, err := os.Lstat(filepath.Join(root, gone)); err == nil {
			t.Errorf("%s is still there after the restore", gone)
		}
	}
	fi, _ := os.Stat(filepath.Join(root, "etc/kamailio/kamailio.cfg"))
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	// restoring an empty snapshot removes everything of ours
	if err := Restore(root, render.Files{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := Installed(root); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestSnapshotRefusesWhatARestoreCouldNotPutBack(t *testing.T) {
	root := t.TempDir()
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "etc/kamailio/routes.cfg")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", p); err != nil {
		t.Fatal(err)
	}
	if _, err := Snapshot(root); err == nil {
		t.Error("a snapshot was taken of a symlink in place of a generated file")
	}
}

// The route table is installed in a directory of its own that Kamailio can read, removed when the routes go, and put back by Restore
// with the same modes whatever the umask.
func TestTheRouteTableIsInstalledRemovedAndRestored(t *testing.T) {
	root := t.TempDir()
	f := files()
	f["routes.dbtext"] = "id(int,auto) key_name(string) key_type(int) value_type(int) key_value(string) expires(int)\n1:1:0:0:pbx:0\n"
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "etc/kamailio/dbtext/osbc_routes")
	if read(t, p) != f["routes.dbtext"] {
		t.Fatal("the route table is not where kamailio.cfg reads it")
	}
	snap, err := Snapshot(root)
	if err != nil {
		t.Fatal(err)
	}
	delete(f, "routes.dbtext")
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("the route table is still installed after the routes were removed")
	}
	if err := os.RemoveAll(filepath.Join(root, "etc/kamailio/dbtext")); err != nil {
		t.Fatal(err)
	}
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	if err := Restore(root, snap); err != nil {
		t.Fatal(err)
	}
	if read(t, p) != "id(int,auto) key_name(string) key_type(int) value_type(int) key_value(string) expires(int)\n1:1:0:0:pbx:0\n" {
		t.Error("Restore did not put the route table back")
	}
	if fi, err := os.Stat(filepath.Dir(p)); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("the restored directory has mode %v (%v), want 0755: Kamailio runs unprivileged", fi.Mode().Perm(), err)
	}
}

// With a remote relay the file set has no rtpengine.conf: the relay package's file is left as it is, not removed.
func TestAPackagesRelayFileIsNotRemovedWhenTheFileSetLacksIt(t *testing.T) {
	root := t.TempDir()
	f := files()
	f["rtpengine.conf"] = "rendered\n"
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	delete(f, "rtpengine.conf")
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(root, "etc/rtpengine/rtpengine.conf")) != "rendered\n" {
		t.Error("the relay's file was removed or changed")
	}
}

// A file set without the relay's file (a remote relay) must not need, or create, /etc/rtpengine: a host without the relay package has none.
func TestWithoutTheRelayFileTheRelayDirectoryIsNotCreated(t *testing.T) {
	root := t.TempDir()
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/rtpengine")); err == nil {
		t.Error("etc/rtpengine was created although the file set has no relay file")
	}
}

func TestTheFirewallRulesAreInstalledWhereTheBootUnitLoadsThemAndAreOptional(t *testing.T) {
	if "/"+targets["osbc.nft"].path != render.FirewallPath {
		t.Errorf("the rules install at %s but the SBC loads %s", targets["osbc.nft"].path, render.FirewallPath)
	}
	if !targets["osbc.nft"].optional {
		t.Error("a configuration without interfaces has no rules file")
	}
}

// The relay's file holds the password of the session database of a pair, so it is readable by the relay's group and nobody else; every other file stays world readable.
func TestTheRelaysFileIsReadableByTheRelaysGroupOnly(t *testing.T) {
	var asked []string
	old, oldRoot, oldHas := setGroup, groupRoot, hasGroup
	t.Cleanup(func() { setGroup, groupRoot, hasGroup = old, oldRoot, oldHas })
	setGroup = func(_ *os.File, group string) error { asked = append(asked, group); return nil }
	hasGroup = func(os.FileInfo, string) bool { return true }
	root := t.TempDir()
	groupRoot = root
	f := files()
	f["rtpengine.conf"] = "redis = secret@127.0.0.1:6379/1\n"
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "ngcp-rtpengine" {
		t.Fatalf("groups set: %v", asked)
	}
	for p, want := range map[string]os.FileMode{"etc/rtpengine/rtpengine.conf": 0o640, "etc/kamailio/routes.cfg": 0o644} {
		fi, err := os.Stat(filepath.Join(root, p))
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
	// a file that is there with the same content but readable by everyone is replaced
	if err := os.Chmod(filepath.Join(root, "etc/rtpengine/rtpengine.conf"), 0o644); err != nil { //nolint:gosec // a test: the old, open mode
		t.Fatal(err)
	}
	changed, err := Install(root, f)
	if err != nil || len(changed) != 1 || changed[0] != "rtpengine.conf" {
		t.Fatalf("%v %v", changed, err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "etc/rtpengine/rtpengine.conf")); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	// the same again changes nothing
	if changed, err := Install(root, f); err != nil || len(changed) != 0 {
		t.Errorf("%v %v", changed, err)
	}
	// a restore puts it back the same way
	if err := os.Remove(filepath.Join(root, "etc/rtpengine/rtpengine.conf")); err != nil {
		t.Fatal(err)
	}
	if err := Restore(root, render.Files{"rtpengine.conf": "back\n"}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "etc/rtpengine/rtpengine.conf")); fi.Mode().Perm() != 0o640 {
		t.Errorf("restored with mode %v", fi.Mode().Perm())
	}
}

func TestAFileThatCannotBeGivenToItsGroupIsNotInstalledAndNothingChanges(t *testing.T) {
	old, oldRoot := setGroup, groupRoot
	t.Cleanup(func() { setGroup, groupRoot = old, oldRoot })
	setGroup = func(*os.File, string) error { return errors.New("no such group") }
	root := t.TempDir()
	groupRoot = root
	f := files()
	f["rtpengine.conf"] = "redis = secret@127.0.0.1:6379/1\n"
	if _, err := Install(root, f); err == nil {
		t.Fatal("installed")
	}
	for _, p := range []string{"etc/rtpengine/rtpengine.conf", "etc/kamailio/kamailio.cfg"} {
		if _, err := os.Lstat(filepath.Join(root, p)); err == nil {
			t.Errorf("%s was written", p)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(root, "etc/*/.osbc-*")); len(m) != 0 {
		t.Errorf("left over: %v", m)
	}
}

// A tree that is not the host's (a build into a directory, a test) has the relay's file with its mode and without a group that belongs to another machine.
func TestAnotherRootThanTheHostsGetsTheModeButNoGroup(t *testing.T) {
	old := setGroup
	t.Cleanup(func() { setGroup = old })
	setGroup = func(*os.File, string) error { return errors.New("the group of this machine was asked for") }
	root := t.TempDir()
	f := files()
	f["rtpengine.conf"] = "redis = secret@127.0.0.1:6379/1\n"
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "etc/rtpengine/rtpengine.conf")); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
}

func withJournal() render.Files {
	f := files()
	f["journal-retention-days"] = "90\n"
	return f
}

func TestTheJournalRetentionIsInstalledAsAnOptionalJournaldDropIn(t *testing.T) {
	tg, ok := targets["journal-retention-days"]
	if !ok || "/"+tg.path != render.JournalRetentionPath || !tg.optional || tg.keep || tg.group != "" {
		t.Errorf("target %+v, want the optional world readable file at %s", tg, render.JournalRetentionPath)
	}
	root := t.TempDir()
	if _, err := Install(root, withJournal()); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "etc/osbc-journal/retention_days")
	if b, err := os.ReadFile(p); err != nil || !strings.Contains(string(b), "90") { //nolint:gosec // test path
		t.Fatalf("%v %q", err, b)
	}
	// leaving the section out removes the file: the image's default applies again
	if changed, err := Install(root, files()); err != nil || !slices.Contains(changed, "journal-retention-days") {
		t.Fatalf("%v %v", err, changed)
	}
	if _, err := os.Stat(p); err == nil {
		t.Error("the drop-in stayed after the section was removed")
	}
}

// The sidecar's configuration and the copies of its TLS files are read by its group alone, and go when LoST routing does.
func TestTheSidecarsFilesAreReadableByItsGroupOnly(t *testing.T) {
	var asked []string
	old, oldRoot, oldHas := setGroup, groupRoot, hasGroup
	t.Cleanup(func() { setGroup, groupRoot, hasGroup = old, oldRoot, oldHas })
	setGroup = func(_ *os.File, group string) error { asked = append(asked, group); return nil }
	hasGroup = func(os.FileInfo, string) bool { return true }
	root := t.TempDir()
	groupRoot = root
	f := files()
	names := map[string]string{render.LoSTConfigFile: "osbc.json", render.LoSTCAFile: "lost-ca.pem", render.LoSTCertificateFile: "lost-client.crt", render.LoSTPrivateKeyFile: "lost-client.key"}
	for n := range names {
		f[n] = n + "\n"
	}
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 4 || slices.ContainsFunc(asked, func(g string) bool { return g != "osbc-lost" }) {
		t.Errorf("groups set: %v", asked)
	}
	for n, p := range names {
		fi, err := os.Stat(filepath.Join(root, "etc/osbc-lost", p))
		if err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", n, fi, err)
		}
	}
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	for _, p := range names {
		if _, err := os.Lstat(filepath.Join(root, "etc/osbc-lost", p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is left", p)
		}
	}
}

// The MSRP sidecar's configuration is read by its group alone, and goes when the section does.
func TestTheMSRPSidecarsFileIsReadableByItsGroupOnly(t *testing.T) {
	var asked []string
	old, oldRoot, oldHas := setGroup, groupRoot, hasGroup
	t.Cleanup(func() { setGroup, groupRoot, hasGroup = old, oldRoot, oldHas })
	setGroup = func(_ *os.File, group string) error { asked = append(asked, group); return nil }
	hasGroup = func(os.FileInfo, string) bool { return true }
	root := t.TempDir()
	groupRoot = root
	f := files()
	f[render.MSRPConfigFile] = "{}\n"
	if _, err := Install(root, f); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "osbc-msrp" {
		t.Errorf("groups set: %v", asked)
	}
	fi, err := os.Stat(filepath.Join(root, "etc/osbc-msrp/osbc.json"))
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("%v %v", fi, err)
	}
	if _, err := Install(root, files()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "etc/osbc-msrp/osbc.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file is left: %v", err)
	}
}
