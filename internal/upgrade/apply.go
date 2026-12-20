// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Packages are the packages an upgrade moves, by name.
var Packages = []string{"osbc", "kamailio", "rtpengine"}

const (
	stagingDir  = "staging"
	previousDir = "previous"
)

// Run runs a command (never through a shell) and returns its standard output.
type Run func(name string, args ...string) ([]byte, error)

// Env is what Apply does to the host. Everything that touches the host is here, so that the order of the steps and every way back can be tested.
type Env struct {
	StageRoot  string // the state folder: root-owned, mode 0700; holds `previous` (the verified packages of the release that runs now)
	Run        Run
	Mountinfo  func() ([]byte, error) // /proc/self/mountinfo
	Resolve    func(path string) (string, error)
	Free       func(dir string) (uint64, error) // bytes free for the state folder
	Lock       func() (unlock func(), err error)
	Quiesce    func() error // refuses new calls; refuses the active node of a pair (decision 5)
	Drain      func() error // waits for calls to end, up to a limit
	Resume     func() error
	SaveConfig func() (restore func() error, err error) // exports the configuration; restore imports it again
	Check      func() error                             // renders the configuration with the NEW binaries and checks it, before anything is restarted
	Restart    func() error
	Health     func() error // the service is up, its configuration is clean, and a self-test call went through
	Audit      func(event string, kv ...string)
	Now        func() time.Time
}

// Apply upgrades this host from the medium mounted at iso. In this order, and a step that fails stops what follows it:
// nothing changes until the medium is mounted read-only with nodev, nosuid and noexec, is signed, is for this host, fits, and a verified copy of the release that
// runs now is kept to go back to; then the configuration is saved, the node quiesced and drained, the packages are upgraded from the copy (never from the medium),
// the configuration is checked with the new binaries before any restart, the services restarted and the health checked. Any failure after the quiesce takes the
// way back (downgrade from the kept copy, import of the saved configuration, restart, health) and resumes the node only when it is healthy again.
func Apply(iso string, keys []ed25519.PublicKey, host, arch string, env Env) (err error) {
	unlock, err := env.Lock()
	if err != nil {
		return fmt.Errorf("upgrade: %w", err)
	}
	defer unlock()
	if err := stateFolderOK(env.StageRoot); err != nil {
		return err
	}
	if err := mountedSafely(iso, env); err != nil {
		return err
	}
	staging := filepath.Join(env.StageRoot, stagingDir)
	if err := os.RemoveAll(staging); err != nil {
		return errors.New("upgrade: a leftover staging folder cannot be removed")
	}
	m, err := stageIf(iso, keys, staging, func(m Manifest) error {
		if err := CheckApplicable(m, host, arch); err != nil {
			return err
		}
		var total uint64
		for _, f := range m.Files {
			total += uint64(f.Size) //nolint:gosec // validated not negative
		}
		free, err := env.Free(env.StageRoot)
		if err != nil || free < 3*total {
			return errors.New("upgrade: there is not room for the packages, their copy and the installation")
		}
		return nil
	})
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(staging) }()
	prevDir := filepath.Join(env.StageRoot, previousDir)
	prev, err := Open(prevDir, keys)
	if err != nil {
		return fmt.Errorf("upgrade: there is no verified copy of the release that runs now to go back to: %w", err)
	}
	env.Audit("upgrade-start", "from", host, "to", m.Version, "manifest", m.ManifestSHA256, "key", m.KeyID)
	installed, err := env.Run("rpm", append([]string{"-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\\n"}, Packages...)...)
	if err != nil {
		return errors.New("upgrade: the installed packages cannot be listed")
	}
	env.Audit("upgrade-installed", "packages", strings.Join(strings.Fields(strings.ReplaceAll(string(bytes.TrimSpace(installed)), "\n", ",")), " "))
	restore, err := env.SaveConfig()
	if err != nil {
		return fmt.Errorf("upgrade: the configuration cannot be saved: %w", err)
	}
	if err := env.Quiesce(); err != nil {
		return fmt.Errorf("upgrade: the node is not quiesced, nothing was changed: %w", err)
	}
	back := func(cause error) error { return rollback(env, prevDir, prev.Version, restore, cause) }
	if err := env.Drain(); err != nil {
		// nothing is installed yet: the node takes calls again, and there is nothing to go back from
		env.Audit("upgrade-stopped", "cause", err.Error())
		if rerr := env.Resume(); rerr != nil {
			return fmt.Errorf("upgrade: calls did not end (%w) and the node could not be resumed: %w", err, rerr)
		}
		return fmt.Errorf("upgrade: calls did not end in time, nothing was changed: %w", err)
	}
	if _, err := env.Run("dnf", dnfArgs("upgrade", filepath.Join(staging, RepoDir))...); err != nil {
		return back(fmt.Errorf("the package transaction failed: %w", err))
	}
	if err := env.Check(); err != nil {
		return back(fmt.Errorf("the configuration is not accepted by the new release: %w", err))
	}
	if err := env.Restart(); err != nil {
		return back(fmt.Errorf("the services did not restart: %w", err))
	}
	if err := env.Health(); err != nil {
		return back(fmt.Errorf("the new release is not healthy: %w", err))
	}
	// the new release is what is kept to go back to next time
	rotErr := rotate(env.StageRoot, staging)
	env.Audit("upgrade-done", "version", m.Version)
	if err := env.Resume(); err != nil {
		return fmt.Errorf("upgrade: version %s runs, but the node could not be resumed and stays quiesced: %w", m.Version, err)
	}
	return rotErr
}

// rollback takes the way back after cause: and resumes the node only when the old release is healthy again.
func rollback(env Env, prevDir, prevVersion string, restore func() error, cause error) error {
	env.Audit("rollback-start", "cause", cause.Error(), "to", prevVersion)
	fail := func(step string, err error) error {
		env.Audit("rollback-failed", "step", step, "error", err.Error())
		return fmt.Errorf("upgrade failed (%w) and the rollback failed at %s (%w): the node is NOT rolled back and stays quiesced", cause, step, err)
	}
	if _, err := env.Run("dnf", dnfArgs("downgrade", filepath.Join(prevDir, RepoDir))...); err != nil {
		return fail("the downgrade", err)
	}
	if err := restore(); err != nil {
		return fail("the import of the configuration", err)
	}
	if err := env.Restart(); err != nil {
		return fail("the restart", err)
	}
	if err := env.Health(); err != nil {
		return fail("the health check", err)
	}
	if err := env.Resume(); err != nil {
		return fail("the resume", err)
	}
	env.Audit("rollback-done", "version", prevVersion)
	return fmt.Errorf("upgrade failed (%w): rolled back to version %s", cause, prevVersion)
}

// dnfArgs is a transaction from the staged repository only: no other repository, no network, the three packages by name.
func dnfArgs(verb, repo string) []string {
	return append([]string{verb, "-y", "--disablerepo=*", "--repofrompath=osbc-upgrade," + repo, "--enablerepo=osbc-upgrade",
		"--setopt=osbc-upgrade.gpgcheck=0", "--setopt=skip_if_unavailable=0", "--setopt=install_weak_deps=0"}, Packages...)
}

// rotate makes the staged release the one to go back to.
func rotate(root, staging string) error {
	prev, old := filepath.Join(root, previousDir), filepath.Join(root, previousDir+".old")
	if err := os.RemoveAll(old); err != nil {
		return errors.New("upgrade: the previous release cannot be replaced")
	}
	if err := os.Rename(prev, old); err != nil {
		return errors.New("upgrade: the previous release cannot be replaced")
	}
	if err := os.Rename(staging, prev); err != nil {
		_ = os.Rename(old, prev) // the old way back is kept
		return errors.New("upgrade: the new release cannot be kept to go back to")
	}
	_ = os.RemoveAll(old)
	return nil
}

func stateFolderOK(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || !ownedByKeyOwner(fi) || fi.Mode().Perm()&0o077 != 0 {
		return errors.New("upgrade: the state folder is not a folder of the trusted user that nobody else can use")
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
