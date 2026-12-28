// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Packages are the packages every release has, by the name the package manager has for them (a name that a package only provides is not found by a query). All of them are on
// every host: a query for one that is not installed fails. An upgrade moves them and Libraries.
var Packages = []string{"osbc", "kamailio", "kamailio-http_client", "kamailio-tls", "ngcp-rtpengine", "ngcp-rtpengine-kmod-src"}

// Libraries are what a media relay with transcoding needs beyond an image of a release without it: our codec libraries, the two codec libraries of the system and
// what spandsp brings with it. An upgrade moves them with Packages. A release holds all of them or, from before transcoding, none; a host that runs an earlier release, or
// that went back to one, may have none, all or some of them installed.
var Libraries = []string{"osbc-ffmpeg-libs", "spandsp", "bcg729", "libtiff", "libjpeg-turbo", "libwebp", "jbigkit-libs"}

const (
	stagingDir   = "staging"
	previousDir  = "previous"
	oldDir       = "previous.old"
	acceptedFile = "accepted-sha256" // in a kept release: the hash of the manifest it was accepted with
	journalFile  = "upgrade.journal"
)

// Run runs a command (never through a shell) and returns its standard output.
type Run func(name string, args ...string) ([]byte, error)

// Services are the services of ours that ran before the packages were touched. They are kept in the journal: one that the new release broke does not run any more when
// the way back begins.
type Services struct {
	Units   []string `json:"units"`             // they decide whether a release is healthy
	Helpers []string `json:"helpers,omitempty"` // they could not stay up before either: started, reported, and they decide nothing
}

// maxRepairs is how often the host is repaired and started again for one upgrade: a disk that loses what is written would do it for ever.
const maxRepairs = 3

// Env is what Apply does to the host. Everything that touches the host is here, so that the order of the steps and every way back can be tested.
type Env struct {
	TakeTest      bool   // a test medium is taken: this host runs a test release, or a person said so on the command line
	StageRoot     string // the state folder: root-owned, mode 0700, under folders nobody else can write; holds `previous` (the packages of the release that runs now)
	Run           Run
	Mountinfo     func() ([]byte, error) // /proc/self/mountinfo
	Resolve       func(path string) (string, error)
	Free          func(dir string) (uint64, error) // bytes free for the state folder
	Lock          func() (unlock func(), err error)
	Frozen        func() bool
	Freeze        func(on bool) error // no configuration change from the start until the node is upgraded or back (internal/freeze)
	Quiesce       func() error        // refuses new calls; refuses the active node of a pair (decision 5)
	Drain         func() error        // waits for calls to end, up to a limit
	Resume        func() error
	SaveConfig    func() error // exports the configuration to a durable place of the host
	RestoreConfig func() error // imports the last export again
	Check         func() error // renders the configuration with the NEW binaries and checks it, before anything is restarted
	Settle        func() error // puts the ownership, the folders and the enabled units of the host right, after every package transaction
	Running       func() (Services, error)
	Restart       func(was Services) error
	Sync          func()                                // makes everything that was written durable: the package manager does not
	Rescue        func(on bool) error                   // puts a copy of this program and a unit for the boot outside of the packages, or takes them away
	Damaged       func(packages []string) (bool, error) // whether one of these is not installed, or a file of one is not what the package has
	Reinstall     func(rpms []string) error
	Health        func() error // the service is up, its configuration is clean, and a self-test call went through
	// Audit records an event; every value is "key=value" with no message text of an error that carries paths or command output.
	Audit func(event string, kv ...string)
}

// coded is a refusal with the reason code that goes on record.
type coded struct {
	code string
	err  error
}

func (c coded) Error() string { return c.err.Error() }
func (c coded) Unwrap() error { return c.err }

func refusal(code string, err error) error { return coded{code, err} }

// rotateHook is a hook of the tests: it runs between the two renames of a rotation.
var rotateHook func()

// journal says that an upgrade is under way: written and made durable before the packages are touched, removed when the node is resumed.
type journal struct {
	Phase    string `json:"phase"` // "installing": the packages may be half changed; "healthy": the new release runs and only the keeping of it and the resume are left
	From     string `json:"from"`
	To       string `json:"to"`
	Manifest string `json:"manifest"`
	// Services ran before the packages were touched; Repairs is how often damaged packages were installed again (Repair)
	Services Services `json:"services"`
	Repairs  int      `json:"repairs,omitempty"`
}

func writeJournal(root string, j journal) error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	tmp := filepath.Join(root, journalFile+".tmp")
	if err := writeSynced(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(root, journalFile)); err != nil {
		return err
	}
	return syncDir(root)
}

func readJournal(root string) (journal, error) {
	var j journal
	b, err := os.ReadFile(filepath.Join(root, journalFile)) //nolint:gosec // our state folder
	if err != nil {
		return j, err
	}
	if err := json.Unmarshal(b, &j); err != nil || (j.Phase != "installing" && j.Phase != "healthy") {
		return j, errors.New("upgrade: the journal of an upgrade cannot be read")
	}
	return j, nil
}

// ended takes the journal away, and then what would repair the host after a power loss.
func ended(env Env) {
	_ = os.Remove(filepath.Join(env.StageRoot, journalFile))
	_ = syncDir(env.StageRoot)
	if err := env.Rescue(false); err != nil { // it does nothing without a journal
		env.Audit("rescue-left")
	}
}

func clip(err error) string { return CleanLine(err.Error(), 200) }

// Apply upgrades this host from the medium mounted at iso. In this order, and a step that fails stops what follows it:
// nothing changes until the medium is mounted read-only with nodev, nosuid and noexec, is signed, is for this host, fits, and a verified copy of the release that
// runs now (and is what runs: its package versions are the installed ones) is kept to go back to; then the node is quiesced and drained, the configuration saved,
// an intent is made durable, the packages are upgraded from the verified copy (never from the medium) with no service restarted by their scriptlets, the
// installed versions are checked against the copy, the configuration is checked with the new binaries before any restart, the services restarted and the health
// checked. Any failure after the quiesce takes the way back (the kept release is synced back, the configuration imported, restart, health) and the node is
// resumed only when it is healthy again; a power loss is recovered by Recover from the intent that was made durable.
func Apply(iso string, keys []ed25519.PublicKey, host, arch string, env Env) error {
	err := apply(iso, keys, host, arch, env)
	// the staged copy goes unless an unfinished upgrade still needs it (a power loss runs no code at all, and then it is the journal that says)
	if _, jerr := os.Lstat(filepath.Join(env.StageRoot, journalFile)); jerr != nil {
		_ = os.RemoveAll(filepath.Join(env.StageRoot, stagingDir))
	}
	return err
}

func apply(iso string, keys []ed25519.PublicKey, host, arch string, env Env) error {
	var info []string
	refuse := func(err error) error {
		code := "medium"
		var c coded
		if errors.As(err, &c) {
			code = c.code
		}
		env.Audit("upgrade-refused", append([]string{"reason=" + code}, info...)...)
		return err
	}
	unlock, err := env.Lock()
	if err != nil {
		return refuse(refusal("lock", fmt.Errorf("upgrade: %w", err)))
	}
	defer unlock()
	if err := stateFolderOK(env.StageRoot); err != nil {
		return refuse(refusal("state", err))
	}
	if _, err := os.Lstat(filepath.Join(env.StageRoot, journalFile)); err == nil {
		return refuse(refusal("unfinished", errors.New("upgrade: an upgrade did not finish: recover the node first")))
	}
	if err := mountedSafely(iso, env); err != nil {
		return refuse(refusal("mount", err))
	}
	staging := filepath.Join(env.StageRoot, stagingDir)
	if err := os.RemoveAll(staging); err != nil {
		return refuse(refusal("state", errors.New("upgrade: a leftover staging folder cannot be removed")))
	}
	m, err := stageIf(iso, keys, staging, func(m Manifest) error {
		info = []string{"manifest=" + m.ManifestSHA256, "key=" + m.KeyID, "to=" + m.Version}
		if m.Test {
			info = append(info, "medium=test")
			if !env.TakeTest {
				return refusal("test", ErrTestMedium)
			}
		}
		if err := CheckApplicable(m, host, arch); err != nil {
			return refusal("version", err)
		}
		var total uint64
		for _, f := range m.Files {
			total += uint64(f.Size) //nolint:gosec // validated not negative
		}
		free, err := env.Free(env.StageRoot)
		if err != nil || free < 3*total {
			return refusal("space", errors.New("upgrade: there is not room for the packages, their copy and the installation"))
		}
		return nil
	})
	if err != nil {
		return refuse(err)
	}
	want, err := nevras(m.Files)
	if err != nil || !whole(want, m.Version) || want["osbc"] != m.Version+"-"+packageRelease(m.Test) {
		return refuse(refusal("medium", errors.New("upgrade: the medium does not carry every package of its release, or one of another kind of build")))
	}
	prevDir := filepath.Join(env.StageRoot, previousDir)
	prev, err := openPrevious(env.StageRoot, keys)
	if err != nil {
		return refuse(refusal("previous", fmt.Errorf("upgrade: there is no verified copy of the release that runs now to go back to: %w", err)))
	}
	if prev.Version != host || prev.Arch != arch {
		return refuse(refusal("previous", errors.New("upgrade: the kept copy is not of the release that runs now")))
	}
	prevWant, err := nevras(prev.Files)
	if err == nil && !whole(prevWant, prev.Version) {
		err = errors.New("upgrade: the kept copy does not hold every package of its release")
	}
	if err != nil {
		return refuse(refusal("previous", err))
	}
	have, err := installedVersions(env)
	if err != nil {
		return refuse(refusal("rpm", err))
	}
	if err := keptIsInstalled(have, prevWant); err != nil {
		return refuse(refusal("previous", fmt.Errorf("upgrade: the kept copy is not what is installed: %w", err)))
	}
	// it stays while the journal says that the upgrade did not end; every other way out of here lifts it
	if err := env.Freeze(true); err != nil {
		return refuse(refusal("freeze", errors.New("upgrade: the configuration cannot be frozen, nothing was changed")))
	}
	defer unfreeze(env)
	env.Audit("upgrade-start", append([]string{"from=" + host}, info...)...)
	if err := env.Quiesce(); err != nil {
		return refuse(refusal("quiesce", fmt.Errorf("upgrade: the node is not quiesced, nothing was changed: %w", err)))
	}
	stop := func(code string, cause error) error { // nothing is installed yet: the node takes calls again
		env.Audit("upgrade-stopped", "reason="+code, "error="+clip(cause))
		if rerr := env.Resume(); rerr != nil {
			return fmt.Errorf("upgrade: %w, and the node could not be resumed: %w", cause, rerr)
		}
		return fmt.Errorf("upgrade: %w, nothing was changed", cause)
	}
	if err := env.Drain(); err != nil {
		return stop("drain", fmt.Errorf("calls did not end in time: %w", err))
	}
	if err := env.SaveConfig(); err != nil {
		return stop("config", fmt.Errorf("the configuration cannot be saved: %w", err))
	}
	if err := writeSynced(filepath.Join(staging, acceptedFile), []byte(m.ManifestSHA256+"\n"), 0o600); err != nil {
		return stop("state", errors.New("the staged release cannot be marked"))
	}
	was, err := env.Running()
	if err != nil {
		return stop("services", errors.New("the services that run cannot be listed"))
	}
	// a power loss while the packages are written leaves their files empty, this program and its recovery among them: what repairs that is not in a package
	if err := env.Rescue(true); err != nil {
		return stop("rescue", errors.New("what repairs the host after a power loss cannot be put in place"))
	}
	if err := writeJournal(env.StageRoot, journal{Phase: "installing", From: host, To: m.Version, Manifest: m.ManifestSHA256, Services: was}); err != nil {
		return stop("state", errors.New("the intent of the upgrade cannot be made durable"))
	}
	back := func(cause error) error { return rollback(env, prevDir, prev, prevWant, was, cause) }
	// a library that is not installed is not named: it comes because the relay requires it
	moved := slices.DeleteFunc(names(want), func(n string) bool { return slices.Contains(Libraries, n) && have[n] == "" })
	if _, err := env.Run("env", dnfArgs("upgrade", filepath.Join(staging, RepoDir), moved)...); err != nil {
		return back(fmt.Errorf("the package transaction failed: %w", err))
	}
	env.Sync()
	have, err = installedVersions(env)
	if err != nil {
		return back(err)
	}
	// "upgrade" never lowers: a library that is newer than the medium's (left by a way back, say) is brought to the medium's version
	if other := differing(have, pick(want, Libraries)); len(other) > 0 {
		if _, err := env.Run("env", dnfArgs("distro-sync", filepath.Join(staging, RepoDir), other)...); err != nil {
			return back(fmt.Errorf("the package transaction of the libraries failed: %w", err))
		}
		env.Sync()
		if have, err = installedVersions(env); err != nil {
			return back(err)
		}
	}
	env.Audit("upgrade-installed-after", "packages="+listVersions(pick(have, Packages)), "libraries="+listVersions(pick(have, Libraries))) // two values: one is cut
	if err := sameVersions(have, want); err != nil {
		return back(fmt.Errorf("the installed packages are not those of the medium: %w", err))
	}
	if err := wholeLibraries(env, staging, m, names(pick(want, Libraries))); err != nil {
		return back(err)
	}
	if err := env.Settle(); err != nil {
		return back(fmt.Errorf("the host is not set up for the new release: %w", err))
	}
	if err := env.Check(); err != nil {
		return back(fmt.Errorf("the configuration is not accepted by the new release: %w", err))
	}
	if err := env.Restart(was); err != nil {
		return back(fmt.Errorf("the services did not restart: %w", err))
	}
	if err := env.Health(); err != nil {
		return back(fmt.Errorf("the new release is not healthy: %w", err))
	}
	if err := writeJournal(env.StageRoot, journal{Phase: "healthy", From: host, To: m.Version, Manifest: m.ManifestSHA256}); err != nil {
		return back(errors.New("the new release cannot be recorded as healthy"))
	}
	return finish(env, m.Version)
}

// keptIsInstalled says whether the kept release is what runs: the six packages at its versions, and each library it holds installed. A library may have another
// version: the tool of a release before transcoding moves the six alone, and leaves a library that an earlier try installed. An upgrade moves the libraries in either
// direction, and its way back takes those of the kept release.
func keptIsInstalled(have, kept map[string]string) error {
	if err := sameVersions(have, pick(kept, Packages)); err != nil {
		return err
	}
	for _, n := range names(pick(kept, Libraries)) {
		if have[n] == "" {
			return fmt.Errorf("%s is not installed", n)
		}
	}
	return nil
}

// differing are the packages of want that are installed at another version.
func differing(have, want map[string]string) []string {
	return slices.DeleteFunc(names(want), func(n string) bool { return have[n] == "" || have[n] == want[n] })
}

// wholeLibraries installs the libraries of the medium again when one is damaged. One that was on the host before (left by a way back) can have the version of the medium
// and empty files, after a power loss: the transaction then does nothing with it.
func wholeLibraries(env Env, staging string, m Manifest, libs []string) error {
	if len(libs) == 0 {
		return nil
	}
	damaged, err := env.Damaged(libs)
	if err == nil && damaged {
		rpms := slices.DeleteFunc(keptRPMs(staging, m), func(p string) bool {
			n, _, _ := parseRPMName(filepath.Base(p))
			return !slices.Contains(libs, n)
		})
		if err = env.Reinstall(rpms); err == nil {
			env.Sync()
			if damaged, err = env.Damaged(libs); err == nil && damaged {
				err = errors.New("still damaged")
			}
		}
	}
	if err != nil {
		return fmt.Errorf("the libraries of the media relay are not whole: %w", err)
	}
	return nil
}

// unfreeze lets the configuration be changed again, unless the upgrade did not end.
func unfreeze(env Env) {
	if _, err := os.Lstat(filepath.Join(env.StageRoot, journalFile)); err == nil {
		return
	}
	if err := env.Freeze(false); err != nil {
		env.Audit("unfreeze-failed")
	}
}

// finish keeps the new release to go back to next time, says so, resumes the node and ends the journal. It is the same after a power loss.
func finish(env Env, version string) error {
	rotErr := finishRotate(env.StageRoot)
	if rotErr != nil {
		env.Audit("upgrade-keep-failed", "error="+clip(rotErr))
	}
	env.Audit("upgrade-done", "version="+version)
	if err := env.Resume(); err != nil {
		return fmt.Errorf("upgrade: version %s runs, but the node could not be resumed and stays quiesced: %w", version, err)
	}
	if rotErr == nil {
		ended(env)
	}
	return rotErr
}

// ErrOnlyStarted says that an upgrade was interrupted before it changed anything: the configuration is not frozen any more, and there is nothing else to recover.
var ErrOnlyStarted = errors.New("upgrade: it was interrupted before anything was installed; the configuration can be changed again (resume the node if it is still quiesced)")

// Recover finishes or undoes an upgrade that did not end (a power loss, a rollback that failed): after the new release was found healthy it is kept and the
// node resumed; before that the way back is taken.
func Recover(keys []ed25519.PublicKey, env Env) error {
	unlock, err := env.Lock()
	if err != nil {
		return fmt.Errorf("upgrade: %w", err)
	}
	defer unlock()
	if err := stateFolderOK(env.StageRoot); err != nil {
		return err
	}
	defer unfreeze(env) // a journal that cannot be read keeps the configuration frozen
	j, err := readJournal(env.StageRoot)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if env.Frozen() {
				env.Audit("upgrade-start-undone")
				return ErrOnlyStarted
			}
			return errors.New("upgrade: there is no unfinished upgrade")
		}
		return err
	}
	if err := env.Freeze(true); err != nil { // it is frozen already, unless somebody took the file away; the recovery matters more
		env.Audit("freeze-failed")
	}
	env.Audit("upgrade-recover", "phase="+j.Phase, "to="+j.To, "manifest="+j.Manifest)
	if j.Phase == "healthy" {
		return finish(env, j.To)
	}
	prev, err := openPrevious(env.StageRoot, keys)
	if err != nil {
		return fmt.Errorf("upgrade: there is no verified copy of the release to go back to: %w", err)
	}
	prevWant, err := nevras(prev.Files)
	if err != nil {
		return err
	}
	if step, err := restoreRelease(env, filepath.Join(env.StageRoot, previousDir), prev, prevWant, j.Services); err != nil {
		env.Audit("rollback-failed", "step="+step, "error="+clip(err))
		return fmt.Errorf("upgrade: the recovery failed at %s: %w", step, err)
	}
	_ = os.RemoveAll(filepath.Join(env.StageRoot, stagingDir))
	ended(env)
	env.Audit("rollback-done", "version="+prev.Version)
	return nil
}

// keptRPMs are the files of the packages and libraries in a release folder.
func keptRPMs(dir string, m Manifest) []string {
	var rpms []string
	for _, f := range m.Files {
		if n, _, ok := parseRPMName(path.Base(f.Path)); ok && moves(n) {
			rpms = append(rpms, filepath.Join(dir, filepath.FromSlash(f.Path)))
		}
	}
	return rpms
}

// Repair is what the copy of this program outside of the packages does at the boot after a power loss, before the services start. The package manager does not make the
// files it writes durable: a host that lost its power in a transaction has files that are empty, or a record that is behind the files. When a file of the packages is
// not what it should be, the kept release is installed over whatever is there. It says whether the host has to start again (the units it started with were damaged
// too); the recovery of that boot then takes the ordinary way back. It never says so twice for the same damage: a repair that did not help is an error.
func Repair(keys []ed25519.PublicKey, env Env) (again bool, err error) {
	unlock, err := env.Lock()
	if err != nil {
		return false, fmt.Errorf("upgrade: %w", err)
	}
	defer unlock()
	if err := stateFolderOK(env.StageRoot); err != nil {
		return false, err
	}
	j, err := readJournal(env.StageRoot)
	if errors.Is(err, fs.ErrNotExist) || err == nil && j.Phase != "installing" {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// what is looked at is what can be put back: a library that the kept release does not hold must not keep the services down
	prev, perr := openPrevious(env.StageRoot, keys)
	kept := Packages
	if perr == nil {
		if have, err := nevras(prev.Files); err == nil {
			kept = append(slices.Clone(Packages), names(pick(have, Libraries))...)
		}
	}
	damaged, err := env.Damaged(kept)
	if err != nil || !damaged {
		return false, err
	}
	env.Audit("repair-start", "to="+j.From)
	if perr != nil {
		return false, fmt.Errorf("upgrade: there is no verified copy of the release to repair the host with: %w", perr)
	}
	if j.Repairs >= maxRepairs {
		env.Audit("repair-failed", "error=too many times")
		return false, errors.New("upgrade: the packages were repaired and the host started again, and their files are damaged again: look at the disk")
	}
	j.Repairs++
	if err := writeJournal(env.StageRoot, j); err != nil {
		return false, errors.New("upgrade: the repair cannot be recorded, so it is not made (the host could start again and again)")
	}
	if err := env.Reinstall(keptRPMs(filepath.Join(env.StageRoot, previousDir), prev)); err != nil {
		env.Audit("repair-failed", "error="+clip(err))
		return false, fmt.Errorf("upgrade: the packages could not be installed again: %w", err)
	}
	env.Sync()
	if damaged, err := env.Damaged(kept); err != nil || damaged {
		env.Audit("repair-failed", "error=still damaged")
		return false, errors.New("upgrade: files of the packages are still damaged after the repair")
	}
	env.Audit("repair-done", "version="+prev.Version)
	return true, nil
}

// restoreRelease puts the kept release back, whatever the packages are now (a failed transaction can leave any mix): it syncs the packages to the
// versions of the kept repository, in either direction, imports the configuration, restarts, checks the health and the versions, and resumes the node.
func restoreRelease(env Env, prevDir string, prev Manifest, prevWant map[string]string, was Services) (string, error) {
	if _, err := env.Run("env", dnfArgs("distro-sync", filepath.Join(prevDir, RepoDir), names(prevWant))...); err != nil {
		return "the package transaction", err
	}
	env.Sync()
	have, err := installedVersions(env)
	if err == nil {
		err = sameVersions(have, prevWant)
	}
	if err != nil {
		return "the check of the installed packages", err
	}
	// the record can say the kept release while the files are damaged (a power loss): the transaction then did nothing
	damaged, err := env.Damaged(names(prevWant))
	if err == nil && damaged {
		if err = env.Reinstall(keptRPMs(prevDir, prev)); err == nil {
			env.Sync()
			if damaged, err = env.Damaged(names(prevWant)); err == nil && damaged {
				err = errors.New("files of the packages are still damaged")
			}
		}
	}
	if err != nil {
		return "the check of the installed files", err
	}
	if err := env.Settle(); err != nil {
		return "the setup of the host", err
	}
	if err := env.RestoreConfig(); err != nil {
		return "the import of the configuration", err
	}
	if err := env.Restart(was); err != nil {
		return "the restart", err
	}
	if err := env.Health(); err != nil {
		return "the health check", err
	}
	if err := env.Resume(); err != nil {
		return "the resume", err
	}
	return "", nil
}

// rollback takes the way back after cause.
func rollback(env Env, prevDir string, prev Manifest, prevWant map[string]string, was Services, cause error) error {
	env.Audit("rollback-start", "cause="+clip(cause), "to="+prev.Version)
	if step, err := restoreRelease(env, prevDir, prev, prevWant, was); err != nil {
		env.Audit("rollback-failed", "step="+step, "error="+clip(err))
		return fmt.Errorf("upgrade failed (%w) and the rollback failed at %s (%w): the node is NOT rolled back and stays quiesced; recover it", cause, step, err)
	}
	ended(env)
	env.Audit("rollback-done", "version="+prev.Version)
	return fmt.Errorf("upgrade failed (%w): rolled back to version %s", cause, prev.Version)
}

// dnfArgs is a transaction from one repository only: no other repository, no exclude, no plugin, no cached metadata, no network. It is run with
// SYSTEMD_OFFLINE=1 so that no scriptlet restarts a service before the configuration was checked.
func dnfArgs(verb, repo string, pkgs []string) []string {
	return append([]string{"SYSTEMD_OFFLINE=1", "dnf", verb, "-y", "--disablerepo=*", "--repofrompath=osbc-upgrade," + repo, "--enablerepo=osbc-upgrade",
		"--disableexcludes=all", "--noplugins", "--refresh", "--setopt=osbc-upgrade.gpgcheck=0", "--setopt=skip_if_unavailable=0", "--setopt=install_weak_deps=0"}, pkgs...)
}

func names(m map[string]string) []string {
	var out []string
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// moves says whether an upgrade moves this package.
func moves(name string) bool {
	return slices.Contains(Packages, name) || slices.Contains(Libraries, name)
}

// pick is the part of m with the names given.
func pick(m map[string]string, names []string) map[string]string {
	out := map[string]string{}
	for _, n := range names {
		if v := m[n]; v != "" {
			out[n] = v
		}
	}
	return out
}

// PackageName is the package that a file of a release folder is, when it is one that an upgrade moves.
func PackageName(file string) (string, bool) {
	name, _, ok := parseRPMName(path.Base(file))
	return name, ok
}

// parseRPMName reads name and version-release from the file name of one of the packages of Packages or Libraries: <name>-<version>-<release>.<arch>.rpm.
func parseRPMName(file string) (name, vr string, ok bool) {
	s, found := strings.CutSuffix(file, ".rpm")
	if !found || strings.ContainsAny(s, "/\\ ") {
		return "", "", false
	}
	dot := strings.LastIndex(s, ".")
	if dot < 0 {
		return "", "", false
	}
	s = s[:dot] // without the architecture
	rel := strings.LastIndex(s, "-")
	if rel < 0 {
		return "", "", false
	}
	ver := strings.LastIndex(s[:rel], "-")
	if ver < 0 {
		return "", "", false
	}
	if name = s[:ver]; !moves(name) {
		return "", "", false
	}
	return name, s[ver+1:], true
}

// nevras are the versions the rpm files of a repository say: name -> version-release.
func nevras(files []File) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range files {
		n, v, ok := parseRPMName(path.Base(f.Path))
		if !ok {
			continue
		}
		if old, dup := out[n]; dup && old != v {
			return nil, fmt.Errorf("upgrade: the repository holds two versions of %s", n)
		}
		out[n] = v
	}
	return out, nil
}

// whole says whether the packages are all there, the libraries all or none, and the release is the one of the manifest.
func whole(have map[string]string, version string) bool {
	for _, p := range Packages {
		if have[p] == "" {
			return false
		}
	}
	if n := len(pick(have, Libraries)); n != 0 && n != len(Libraries) {
		return false
	}
	return strings.HasPrefix(have["osbc"], version+"-")
}

// packageRelease is the release of the package osbc on a medium: packaging/sbc/Containerfile gives it. It is not asked of the kept copy: test media of before had the one of a
// release, and a host that runs one is not kept from its next upgrade.
func packageRelease(test bool) string {
	if test {
		return "0.test"
	}
	return "1"
}

func installedVersions(env Env) (map[string]string, error) {
	b, err := env.Run("rpm", append([]string{"-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\\n"}, Packages...)...)
	if err != nil {
		return nil, errors.New("upgrade: the installed packages cannot be listed")
	}
	// -qa lists those that are there and does not fail for the others
	libs, err := env.Run("rpm", append([]string{"-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\\n"}, Libraries...)...)
	if err != nil {
		return nil, errors.New("upgrade: the installed libraries cannot be listed")
	}
	out := map[string]string{}
	for _, l := range strings.Split(string(b)+"\n"+string(libs), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 {
			out[f[0]] = f[1]
		}
	}
	return out, nil
}

func sameVersions(have, want map[string]string) error {
	for n, v := range want {
		if have[n] != v {
			return fmt.Errorf("%s is %s and should be %s", shorten(n), shorten(have[n]), shorten(v))
		}
	}
	return nil
}

func listVersions(m map[string]string) string {
	var parts []string
	for _, n := range names(m) {
		parts = append(parts, n+" "+m[n])
	}
	return strings.Join(parts, ",")
}

// openPrevious verifies the kept release: by the hash of the manifest it was accepted with when this host accepted it (so a key that was rotated out since does
// not lock the host out of its way back), or, for a copy that came with the image, by the signature of a trusted key. Every package is hashed either way.
func openPrevious(root string, keys []ed25519.PublicKey) (Manifest, error) {
	dir := filepath.Join(root, previousDir)
	b, err := os.ReadFile(filepath.Join(dir, acceptedFile)) //nolint:gosec // our state folder
	if err != nil {
		return Open(dir, keys)
	}
	want := strings.TrimSpace(string(b))
	if !validHash(want) {
		return Manifest{}, errors.New("upgrade: the record of the kept release is not valid")
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return Manifest{}, errors.New("upgrade: the kept release cannot be opened")
	}
	defer func() { _ = r.Close() }()
	mb, err := readSmall(r, ManifestFile, MaxManifest)
	if err != nil {
		return Manifest{}, errors.New("upgrade: the kept release has no readable manifest")
	}
	h := sha256.Sum256(mb)
	if hex.EncodeToString(h[:]) != want {
		return Manifest{}, errors.New("upgrade: the kept release is not the one that was accepted")
	}
	m, err := ParseManifest(mb)
	if err != nil {
		return Manifest{}, err
	}
	if err := noExtras(r, m); err != nil {
		return Manifest{}, err
	}
	for _, f := range m.Files {
		if err := copyVerified(r, f, io.Discard); err != nil {
			return Manifest{}, err
		}
	}
	m.ManifestSHA256 = want
	return m, nil
}

// finishRotate makes the staged release the kept one. It can be run again after a power loss at any point: it finishes what was begun.
func finishRotate(root string) error {
	prev, old, stg := filepath.Join(root, previousDir), filepath.Join(root, oldDir), filepath.Join(root, stagingDir)
	if _, err := os.Lstat(stg); err == nil {
		if _, err := os.Lstat(prev); err == nil {
			if err := os.RemoveAll(old); err != nil {
				return errors.New("upgrade: the previous release cannot be replaced")
			}
			if err := os.Rename(prev, old); err != nil {
				return errors.New("upgrade: the previous release cannot be replaced")
			}
		}
		if rotateHook != nil {
			rotateHook()
		}
		if err := os.Rename(stg, prev); err != nil {
			return errors.New("upgrade: the new release cannot be kept to go back to")
		}
		if err := syncDir(root); err != nil {
			return errors.New("upgrade: the new release cannot be kept to go back to")
		}
	}
	_ = os.RemoveAll(old)
	return nil
}

// stateFolderOK says nil for a folder of the trusted user that nobody else can use, under folders that nobody else can change (a sticky folder, /tmp, only
// lets its owner of a name rename it).
func stateFolderOK(dir string) error {
	bad := errors.New("upgrade: the state folder is not a folder of the trusted user that nobody else can use")
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return bad
	}
	fi, err := os.Lstat(real)
	if err != nil || !fi.IsDir() || !ownedByKeyOwner(fi) || fi.Mode().Perm()&0o077 != 0 {
		return bad
	}
	for p := filepath.Dir(real); ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		st, ok := fi.Sys().(*syscall.Stat_t)
		if err != nil || !ok || (st.Uid != KeyOwner && st.Uid != 0) || (fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0) {
			return bad
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	return nil
}

// mountedSafely says nil when iso is the mount point of a medium mounted read-only with nodev, nosuid and noexec.
func mountedSafely(iso string, env Env) error {
	abs, err := filepath.Abs(iso)
	if err == nil {
		abs, err = env.Resolve(abs)
	}
	if err != nil {
		return errors.New("upgrade: the medium cannot be found")
	}
	b, err := env.Mountinfo()
	if err != nil {
		return errors.New("upgrade: the mounts cannot be read")
	}
	var found []string
	var super string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		dash := -1
		for i, w := range f {
			if w == "-" {
				dash = i
				break
			}
		}
		if len(f) < 7 || dash < 6 || len(f) < dash+4 || unescapeMount(f[4]) != abs {
			continue
		}
		found, super = strings.Split(f[5], ","), f[dash+3] // the last mount on the point is the one that shows
	}
	if found == nil {
		return errors.New("upgrade: the medium is not mounted on its own mount point")
	}
	have := map[string]bool{}
	for _, o := range found {
		have[o] = true
	}
	superRO := false
	for _, o := range strings.Split(super, ",") {
		superRO = superRO || o == "ro"
	}
	for _, need := range []string{"ro", "nodev", "nosuid", "noexec"} {
		if !have[need] {
			return fmt.Errorf("upgrade: the medium is not mounted %s", need)
		}
	}
	if !superRO {
		return errors.New("upgrade: the medium is not mounted read-only")
	}
	return nil
}

// unescapeMount reads the octal escapes /proc/self/mountinfo uses (\040 is a space).
func unescapeMount(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				sb.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}
