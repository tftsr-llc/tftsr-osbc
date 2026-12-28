// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// The copy of this program that repairs a host whose packages were half written when the power went, and the unit that runs it at the boot (docs/UPGRADE.md). They
// belong to no package, are made durable before a package is touched, and are taken away when the upgrade has ended.
const (
	rescueProgram = "usr/libexec/osbc-upgrade-rescue"
	rescueUnit    = "etc/systemd/system/osbc-upgrade-rescue.service"
	rescueLink    = "etc/systemd/system/multi-user.target.wants/osbc-upgrade-rescue.service"
)

// damagedMark is there while files of the packages are damaged and could not be repaired (it is gone with the next boot, which looks again). The services of the calls
// do not start then: what loads the firewall, and what keeps them from starting without it, may be among those files.
const damagedMark = "run/osbc-upgrade-damaged"

const guardText = `# Written by osbc-upgrade before it changed the packages, and taken away when it ended.
[Service]
ExecCondition=/usr/bin/test ! -e /` + damagedMark + `
`

func guards(root string) []string {
	var out []string
	for _, u := range []string{"kamailio", "rtpengine"} {
		out = append(out, filepath.Join(root, "etc/systemd/system", u+".service.d/osbc-upgrade-rescue.conf"))
	}
	return out
}

func markDamaged(root string) {
	_ = os.WriteFile(filepath.Join(root, damagedMark), nil, 0o644) //nolint:gosec // whether it is there is all there is to it
}

func clearDamaged(root string) { _ = os.Remove(filepath.Join(root, damagedMark)) }

const rescueText = `# Written by osbc-upgrade before it changed the packages, and taken away when it ended. In no package: those may be what is damaged.
[Unit]
Description=OSBC repair of the packages after a power loss in an upgrade
ConditionPathExists=/var/lib/osbc-upgrade/upgrade.journal
After=local-fs.target
Before=kamailio.service rtpengine.service osbc-api.service osbc-ha.service osbc-upgrade-recover.service

[Service]
Type=oneshot
ExecStart=/` + rescueProgram + ` repair
TimeoutStartSec=1h
UMask=0077
IPAddressDeny=any
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`

// rescue puts the copy, its unit and its link in place (on), each whole and durable, or takes them away.
func rescue(root string, on bool) error {
	prog, unit, link := filepath.Join(root, rescueProgram), filepath.Join(root, rescueUnit), filepath.Join(root, rescueLink)
	if !on {
		var errs []error
		for _, p := range append(guards(root), link, unit, prog) {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		for _, p := range guards(root) {
			_ = os.Remove(filepath.Dir(p)) // only when nothing else is in it
		}
		return errors.Join(errs...)
	}
	self, err := os.Open("/proc/self/exe") // the program that runs, also when its file was replaced
	if errors.Is(err, fs.ErrNotExist) {
		var name string
		if name, err = os.Executable(); err == nil {
			self, err = os.Open(name) //nolint:gosec // this program
		}
	}
	if err != nil {
		return err
	}
	defer func() { _ = self.Close() }()
	if err := putDurable(prog, self, 0o755); err != nil {
		return err
	}
	if err := putDurable(unit, strings.NewReader(rescueText), 0o644); err != nil {
		return err
	}
	for _, p := range guards(root) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // a folder of systemd
			return err
		}
		if err := putDurable(p, strings.NewReader(guardText), 0o644); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil { //nolint:gosec // a folder of systemd
		return err
	}
	if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Symlink("../osbc-upgrade-rescue.service", link); err != nil {
		return err
	}
	return errors.Join(syncFolder(filepath.Dir(link)), syncFolder(filepath.Dir(unit)))
}

// putDurable writes a file beside its place, makes it durable and renames it into place. It is made in the folder it stays in, which gives it the label it needs there.
func putDurable(path string, from io.Reader, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".osbc-rescue-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(tmp, from)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return syncFolder(filepath.Dir(path))
}

func syncFolder(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // a folder of the system
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// verifyPackages asks the package manager which files are not what the packages have. damaged: a program, a unit or another file that nobody changes on purpose, a
// setting that is there and empty, a package that is not there, or one that is there twice. emptied are those settings.
func verifyPackages(o options, packages []string) (damaged bool, emptied []string, err error) {
	listed, err := o.Run("rpm", append([]string{"-q", "--qf", "%{NAME}\\n"}, packages...)...)
	if err != nil || len(strings.Split(strings.TrimSpace(string(listed)), "\n")) != len(packages) {
		damaged = true
	}
	out, err := o.Run("rpm", append([]string{"-V"}, packages...)...)
	if err != nil && strings.TrimSpace(string(out)) == "" {
		return false, nil, errors.New("the installed packages cannot be checked")
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		gone, changed := f[0] == "missing", len(f[0]) == 9 && f[0][2] == '5'
		switch {
		case !gone && len(f[0]) != 9: // "package osbc is not installed", an unmet dependency
			damaged = true
		case len(f) >= 3 && len(f[1]) == 1: // a setting (c) and the like: the host's own, unless it is there and empty
			p := strings.TrimSpace(l[strings.Index(l, " "+f[1]+" ")+3:])
			if fi, err := os.Lstat(p); changed && err == nil && fi.Mode().IsRegular() && fi.Size() == 0 {
				damaged, emptied = true, append(emptied, p)
			}
		case gone || changed:
			damaged = true
		}
	}
	return damaged, emptied, nil
}

// reinstall installs the packages over whatever is there, in one transaction: also over a newer one, the same one, or two at once.
func reinstall(o options, rpms []string) error {
	// only the settings of what is installed here again: one that is taken away and belongs to another package would stay away. The libraries have none.
	var again []string
	for _, n := range upgrade.Packages {
		if slices.ContainsFunc(rpms, func(p string) bool { got, ok := upgrade.PackageName(p); return ok && got == n }) {
			again = append(again, n)
		}
	}
	var emptied []string
	if len(again) > 0 {
		var err error
		if _, emptied, err = verifyPackages(o, again); err != nil {
			return err
		}
	}
	for _, p := range emptied { // the package manager keeps a setting that is there
		if err := os.Remove(p); err != nil {
			return errors.New("a setting that is empty cannot be taken away")
		}
	}
	if _, err := o.Run("env", append([]string{"SYSTEMD_OFFLINE=1", "rpm", "-U", "--force", "--nosignature"}, rpms...)...); err != nil {
		return errors.New("the package manager failed")
	}
	return nil
}

// repairSteps gives the environment what Repair and the steps around the packages need.
func repairSteps(o options, env *upgrade.Env) {
	env.Sync = syncAll
	env.Rescue = func(on bool) error {
		err := rescue(o.Root, on)
		if !on { // systemd still knows the unit and the drop-ins
			_, rerr := o.Run("systemctl", "daemon-reload")
			err = errors.Join(err, rerr)
		}
		return err
	}
	env.Damaged = func(packages []string) (bool, error) { d, _, err := verifyPackages(o, packages); return d, err }
	env.Reinstall = func(rpms []string) error { return reinstall(o, rpms) }
}
