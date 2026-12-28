// SPDX-License-Identifier: AGPL-3.0-only

// Package deploy installs the files the renderer produced where the services read them.
//
// The renderer returns file names; this package owns the one table that says where each belongs, so the
// paths written into kamailio.cfg (render.EgressJSPath, render.DNSNamesPath) and the paths files are
// installed at cannot drift apart without a test failing.
package deploy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// target is where one generated file is installed, relative to the root.
type target struct {
	path     string
	optional bool   // absent from the file set when the configuration does not need it
	keep     bool   // a file of a package: when the file set lacks it, it is left as it is, never removed
	once     bool   // state that starts as the generated file: created when missing, then never written, removed or put back
	group    string // a file that holds a secret: readable by this group (mode 0640) and by nobody else; empty for a world readable file
}

// modeOf is the mode an installed file has.
func modeOf(name string) os.FileMode {
	if targets[name].group != "" {
		return secretMode
	}
	return fileMode
}

// targets maps a generated file name to its installed location. Every file is world readable and owned by
// the user that ran the installer (root on the SBC): none holds a secret except the relay's file (the password of the session database of a pair: mode 0640,
// the relay's group), and Kamailio must be able to read them once it runs unprivileged, but it must never be able to change them.
var targets = map[string]target{
	"kamailio.cfg":           {path: "etc/kamailio/kamailio.cfg"},
	"routes.cfg":             {path: "etc/kamailio/routes.cfg"},
	"osbc-egress.js":         {path: "etc/kamailio/osbc-egress.js"},
	"osbc-dns.json":          {path: "etc/kamailio/osbc-dns.json", optional: true},
	"osbc-dns.sh":            {path: "etc/kamailio/osbc-dns.sh", optional: true}, // not written any more: an earlier release's is taken away
	"kamailio.sysconfig":     {path: "etc/sysconfig/kamailio"},
	"tls.cfg":                {path: "etc/kamailio/tls.cfg", optional: true},
	"dispatcher.list":        {path: "etc/kamailio/dispatcher.list", optional: true},
	"routes.dbtext":          {path: "etc/kamailio/dbtext/osbc_routes", optional: true},
	"maint.dbtext":           {path: "etc/kamailio/dbtext/osbc_maint", optional: true, keep: true, once: true},            // whether the SBC is quiesced: the operator's, once it is there
	"osbc.nft":               {path: "etc/osbc-firewall/osbc.nft", optional: true},                                        // the firewall rules of the interface roles; absent without interfaces
	mediafw.ConfigFile:       {path: "etc/osbc-firewall/media-filter.json", optional: true},                               // the host names of the media filter; absent with no media address closed
	"journal-retention-days": {path: "etc/osbc-journal/retention_days", optional: true},                                   // how long the journal is kept; absent without a logging section (the image's 30 days apply)
	render.ShutdownWaitFile:  {path: "etc/osbc-shutdown/wait_seconds", optional: true},                                    // the limit of the wait before a shutdown; absent for the default
	"valkey.conf":            {path: "etc/valkey/valkey.conf", optional: true, keep: true},                                // the session database of a node of a pair; the package owns the file until a pair is configured
	"capture-secret.cfg":     {path: "etc/kamailio/capture-secret.cfg", optional: true, group: "kamailio"},                // the password of the capture receivers: Kamailio's group reads it and nobody else
	"rtpengine.conf":         {path: "etc/rtpengine/rtpengine.conf", optional: true, keep: true, group: "ngcp-rtpengine"}, // holds the password of the session database of a pair, so the relay's group reads it and nobody else. // the relay package owns the file: with a remote relay the file set lacks it and whatever is there stays
	// the LoST sidecar's configuration and its copies of the files of the TLS context of the LoST servers (osbc-lost may read these and no other key)
	render.LoSTConfigFile:      {path: "etc/osbc-lost/osbc.json", optional: true, group: lostGroup},
	render.LoSTCAFile:          {path: "etc/osbc-lost/" + render.LoSTCAFile, optional: true, group: lostGroup},
	render.LoSTCertificateFile: {path: "etc/osbc-lost/" + render.LoSTCertificateFile, optional: true, group: lostGroup},
	render.LoSTPrivateKeyFile:  {path: "etc/osbc-lost/" + render.LoSTPrivateKeyFile, optional: true, group: lostGroup},
	// the MSRP relay's configuration (osbc-msrp may read it and nothing else of the SBC's)
	render.MSRPConfigFile: {path: "etc/osbc-msrp/osbc.json", optional: true, group: msrpGroup},
	render.MSRPCertFile:   {path: "etc/osbc-msrp/" + render.MSRPCertFile, optional: true, group: msrpGroup}, // MSRPS: the certificate it presents and its key,
	render.MSRPKeyFile:    {path: "etc/osbc-msrp/" + render.MSRPKeyFile, optional: true, group: msrpGroup},  // and no other key of the SBC's
	// the recording service's configuration (osbc-siprec may read it and nothing else of the SBC's)
	render.SIPRECConfigFile: {path: "etc/osbc-siprec/osbc.json", optional: true, group: siprecGroup},
	render.SIPRECCAFile:     {path: "etc/osbc-siprec/" + render.SIPRECCAFile, optional: true, group: siprecGroup},   // a tls transport: the authorities of the recording servers,
	render.SIPRECCertFile:   {path: "etc/osbc-siprec/" + render.SIPRECCertFile, optional: true, group: siprecGroup}, // the certificate it presents
	render.SIPRECKeyFile:    {path: "etc/osbc-siprec/" + render.SIPRECKeyFile, optional: true, group: siprecGroup},  // and its key, and no other key of the SBC's
	// the SNMPv3 agent's configuration with the passwords of its users (osbc-snmp may read it and nothing else of the SBC's)
	render.SNMPConfigFile: {path: "etc/osbc-snmp/osbc.json", optional: true, group: snmpGroup},
	// the call detail record service's limits (osbc-cdr may read them and nothing else of the SBC's)
	render.CDRConfigFile: {path: "etc/osbc-cdr/osbc.json", optional: true, group: cdrGroup},
	// the logging service's configuration and its copies of the files of its TLS context and signing key (osbc-i3log may read these and no other key)
	render.I3ConfigFile:      {path: "etc/osbc-i3log/osbc.json", optional: true, group: i3Group},
	render.I3CAFile:          {path: "etc/osbc-i3log/" + render.I3CAFile, optional: true, group: i3Group},
	render.I3CertificateFile: {path: "etc/osbc-i3log/" + render.I3CertificateFile, optional: true, group: i3Group},
	render.I3PrivateKeyFile:  {path: "etc/osbc-i3log/" + render.I3PrivateKeyFile, optional: true, group: i3Group},
	render.I3SigningKeyFile:  {path: "etc/osbc-i3log/" + render.I3SigningKeyFile, optional: true, group: i3Group},
	render.I3SigningCertFile: {path: "etc/osbc-i3log/" + render.I3SigningCertFile, optional: true, group: i3Group},
}

// lostGroup is the group of the LoST sidecar.
const lostGroup = "osbc-lost"

// msrpGroup is the group of the MSRP relay.
const msrpGroup = "osbc-msrp"

// siprecGroup is the group of the recording service.
const siprecGroup = "osbc-siprec"

// snmpGroup is the group of the SNMPv3 agent.
const snmpGroup = "osbc-snmp"

// cdrGroup is the group of the call detail record service.
const cdrGroup = "osbc-cdr"

// i3Group is the group of the logging service.
const i3Group = "osbc-i3log"

// maxInstalled bounds how much of an installed file Installed reads.
const maxInstalled = 8 << 20

// Installed returns the generated files that are installed under root now, by their generated names (the optional ones only if they are
// there), so that a caller can put them back after a change that failed. A target that is a link, or not a regular file, or too large is
// left out: it is not what the installer wrote.
func Installed(root string) (render.Files, error) {
	out := render.Files{}
	for name, t := range targets {
		if t.once {
			continue
		}
		p := filepath.Join(root, t.path)
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("deploy: %w", err)
		}
		if !fi.Mode().IsRegular() || fi.Size() > maxInstalled {
			continue
		}
		b, err := os.ReadFile(p) //nolint:gosec // a path of the install table
		if err != nil {
			return nil, fmt.Errorf("deploy: %w", err)
		}
		out[name] = string(b)
	}
	return out, nil
}

// Snapshot is Installed for a caller that means to put the files back: it refuses a target that is not a regular file of a sane size
// (a link, a directory), because Restore could not put that back as it was.
func Snapshot(root string) (render.Files, error) {
	for _, t := range targets {
		if t.once {
			continue // not part of a snapshot, so whatever it is does not stop one
		}
		fi, err := os.Lstat(filepath.Join(root, t.path))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("deploy: %w", err)
		}
		if !fi.Mode().IsRegular() || fi.Size() > maxInstalled {
			return nil, fmt.Errorf("deploy: %s is not a regular file of a sane size, so it cannot be put back after a change", filepath.Join(root, t.path))
		}
	}
	return Installed(root)
}

// Restore puts the installed files back exactly as a Snapshot saw them: every file in it written (atomically), every other target
// removed. Unlike Install it does not need a complete set, so it can put back the state of a machine that never had all the files.
func Restore(root string, snap render.Files) error {
	for name := range snap {
		if _, ok := targets[name]; !ok {
			return fmt.Errorf("deploy: unknown generated file %q", name)
		}
	}
	var first error
	note := func(err error) {
		if first == nil && err != nil {
			first = err
		}
	}
	names := order()
	for _, name := range names {
		content, ok := snap[name]
		if !ok || targets[name].once {
			continue
		}
		dest := filepath.Join(root, targets[name].path)
		if _, err := ensureDirs(root, filepath.ToSlash(filepath.Dir(targets[name].path))); err != nil { // the mode does not depend on the umask
			note(err)
			continue
		}
		if same(root, dest, name, content) {
			continue
		}
		tmp, err := writeTemp(root, filepath.Dir(dest), name, content)
		if err != nil {
			note(err)
			continue
		}
		if err := rename(tmp, dest); err != nil {
			_ = os.Remove(tmp)
			note(fmt.Errorf("deploy: %w", err))
		}
	}
	for _, name := range names {
		if _, ok := snap[name]; ok || targets[name].once {
			continue
		}
		if err := os.Remove(filepath.Join(root, targets[name].path)); err != nil && !errors.Is(err, os.ErrNotExist) {
			note(fmt.Errorf("deploy: %w", err))
		}
	}
	return first
}

// Replace writes one file that is installed already, and nothing else. A file that is not there is refused: to add one is a change of the set.
func Replace(root, name, content string) error {
	t, ok := targets[name]
	if !ok || t.once {
		return fmt.Errorf("deploy: %q is not a file that can be replaced", name)
	}
	dest := filepath.Join(root, t.path)
	if _, err := os.Lstat(dest); err != nil {
		return fmt.Errorf("deploy: %w", err)
	}
	if _, err := ensureDirs(root, filepath.ToSlash(filepath.Dir(t.path))); err != nil {
		return err
	}
	if same(root, dest, name, content) {
		return nil
	}
	tmp, err := writeTemp(root, filepath.Dir(dest), name, content)
	if err != nil {
		return err
	}
	if err := rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("deploy: %w", err)
	}
	return nil
}

// order lists every target, kamailio.cfg last: it is the file a reload reads first, and everything it
// includes is already in place by then. It is derived from targets, so a target cannot be required and
// checked yet never written.
func order() []string {
	names := make([]string, 0, len(targets))
	for n := range targets {
		if n != "kamailio.cfg" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return append(names, "kamailio.cfg")
}

const (
	fileMode = 0o644
	// secretMode is the mode of a file that holds a secret: the owner writes, the group of the service that needs it reads.
	secretMode = 0o640
	dirMode    = 0o755
	// Our working files (new content, copies of the old) are named .osbc-*. One older than this was left by
	// a run that was killed, and is removed; a newer one may belong to a run in progress.
	staleAfter = time.Hour
)

// Seams for the tests.
var (
	rename  = os.Rename  // installing a new file
	restore = os.Rename  // putting an old file back
	fileUID = os.Geteuid // the owner an installed file must have
	dirUID  = os.Geteuid // the owner every directory on the way must have
	// groupRoot is the only root whose files are given to their group: the host's. A tree that is built or tested somewhere else (osbc-render -root DIR, a test) has
	// the mode but not the group, which belongs to the host that will run it.
	groupRoot = "/"
	// hasGroup says whether an installed file already belongs to the group.
	hasGroup = func(fi os.FileInfo, group string) bool {
		gr, err := user.LookupGroup(group)
		st, ok := fi.Sys().(*syscall.Stat_t)
		return err == nil && ok && strconv.Itoa(int(st.Gid)) == gr.Gid
	}
	// setGroup gives an installed file to its group; run as root only (a test or a build as another user leaves the group the installer's).
	setGroup = func(f *os.File, group string) error {
		if os.Geteuid() != 0 {
			return nil
		}
		g, err := user.LookupGroup(group)
		if err != nil {
			return err
		}
		gid, err := strconv.Atoi(g.Gid)
		if err != nil {
			return err
		}
		return f.Chown(-1, gid)
	}
)

// step is one file being replaced (or, with tmp empty, removed).
type step struct {
	name, dest, tmp string
	backup          string // the old file, kept until every step succeeded; empty when there was none
	done            bool   // the new file is in place (or the old one is gone, for a removal)
}

// Install writes files under root and returns the names that changed (a file removed because the
// configuration no longer needs it counts). It is all or nothing: the file set and the directories are
// checked, and every new file written under a temporary name, before the first installed file is touched;
// if a later step fails, the files already replaced are put back. A destination that is a symlink is
// replaced, never written through, and a directory on the way that is a symlink, owned by someone else, or
// writable by group or others, is refused. root itself must not be writable by anyone untrusted. Run one installer at a time.
func Install(root string, files render.Files) ([]string, error) {
	if root == "" {
		return nil, errors.New("deploy: no root directory")
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("deploy: root %q is not a directory", root)
	}
	for name := range files {
		if _, ok := targets[name]; !ok {
			return nil, fmt.Errorf("deploy: unknown generated file %q", name)
		}
	}
	for name, t := range targets {
		if _, ok := files[name]; !ok && !t.optional {
			return nil, fmt.Errorf("deploy: generated file %q is missing", name)
		}
	}

	var created []string // directories this run made, removed again if it fails
	var steps []step
	fail := func(err error) ([]string, error) {
		for _, s := range steps {
			if s.tmp != "" {
				_ = os.Remove(s.tmp)
			}
		}
		for i := len(created) - 1; i >= 0; i-- {
			_ = os.Remove(created[i]) // only succeeds while empty
		}
		return nil, err
	}

	swept := map[string]bool{}
	for _, name := range order() {
		if _, ok := files[name]; !ok && targets[name].keep {
			continue // a file of another package that this file set leaves alone: its directory need not exist (a remote relay)
		}
		dir := filepath.Dir(targets[name].path)
		if swept[dir] {
			continue
		}
		swept[dir] = true
		made, err := ensureDirs(root, dir)
		created = append(created, made...)
		if err != nil {
			return fail(err)
		}
		sweep(filepath.Join(root, dir))
	}

	if _, ok := files["maint.dbtext"]; ok {
		if _, err := RepairState(root); err != nil {
			return fail(err)
		}
	}

	var removals []step // done after every new file is in place: the old kamailio.cfg may still use them
	for _, name := range order() {
		dest := filepath.Join(root, targets[name].path)
		content, ok := files[name]
		if !ok && targets[name].keep {
			continue
		}
		if targets[name].once {
			continue // state, written by RepairState below and never reported as a change
		}
		if !ok { // an optional file the configuration no longer needs
			fi, err := os.Lstat(dest)
			switch {
			case errors.Is(err, os.ErrNotExist):
			case err != nil:
				return fail(fmt.Errorf("deploy: %w", err))
			case fi.IsDir():
				return fail(fmt.Errorf("deploy: %s is a directory, not a file to remove", dest))
			default:
				if err := keptBackup(dest, name); err != nil {
					return fail(err)
				}
				removals = append(removals, step{name: name, dest: dest})
			}
			continue
		}
		if fi, err := os.Lstat(dest); err == nil && fi.IsDir() {
			return fail(fmt.Errorf("deploy: %s is a directory", dest))
		}
		if same(root, dest, name, content) {
			continue
		}
		if err := keptBackup(dest, name); err != nil {
			return fail(err)
		}
		tmp, err := writeTemp(root, filepath.Dir(dest), name, content)
		if err != nil {
			return fail(err)
		}
		steps = append(steps, step{name: name, dest: dest, tmp: tmp})
	}
	steps = append(steps, removals...)

	for i := range steps {
		s := &steps[i]
		if err := s.keepOld(); err != nil {
			return nil, rollback(steps, created, fmt.Errorf("deploy: %w", err))
		}
		if s.tmp == "" {
			s.done = true // a removal: keepOld moved the old file aside
			continue
		}
		if err := rename(s.tmp, s.dest); err != nil {
			return nil, rollback(steps, created, fmt.Errorf("deploy: %w", err))
		}
		s.tmp, s.done = "", true
	}

	changed := make([]string, 0, len(steps))
	dirs := map[string]bool{}
	for _, s := range steps {
		if s.backup != "" {
			_ = os.Remove(s.backup)
		}
		changed = append(changed, s.name)
		dirs[filepath.Dir(s.dest)] = true
	}
	for d := range dirs {
		syncDir(d)
	}
	sort.Strings(changed)
	return changed, nil
}

// InstallOne writes one generated file where Install would, and leaves every other alone. It says whether the file changed. Only a file that a file set may lack can be
// installed like this: the others belong together.
func InstallOne(root, name, content string) (bool, error) {
	t, ok := targets[name]
	if !ok || !t.optional || t.keep || t.once {
		return false, fmt.Errorf("deploy: %q is not a file that is installed alone", name)
	}
	if root == "" {
		return false, errors.New("deploy: no root directory")
	}
	if _, err := ensureDirs(root, filepath.ToSlash(filepath.Dir(t.path))); err != nil {
		return false, err
	}
	dest := filepath.Join(root, t.path)
	if same(root, dest, name, content) {
		return false, nil
	}
	tmp, err := writeTemp(root, filepath.Dir(dest), name, content)
	if err != nil {
		return false, err
	}
	if err := rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return false, fmt.Errorf("deploy: %w", err)
	}
	syncDir(filepath.Dir(dest))
	return true, nil
}

// keptBackup refuses to go on when a backup of dest from an earlier run is still there and is not simply a
// second name for the installed file: an earlier rollback that could not restore it left it as the only copy
// of the older file, and this run would delete it.
func keptBackup(dest, name string) error {
	prev := filepath.Join(filepath.Dir(dest), ".osbc-prev-"+name)
	pfi, err := os.Lstat(prev)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("deploy: %w", err)
	}
	if dfi, err := os.Lstat(dest); err == nil && os.SameFile(pfi, dfi) {
		return nil
	}
	return fmt.Errorf("deploy: %s is a backup an earlier run kept: move it back over %s if you want that file, or delete it, then run again", prev, dest)
}

// keepOld sets the installed file aside so a failure later can bring it back: a regular file by a hard
// link (it stays in place until the new one replaces it), a symlink by a rename (the one case with a
// moment where the name is missing). For a removal the move is the removal itself.
func (s *step) keepOld() error {
	fi, err := os.Lstat(s.dest)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	prev := filepath.Join(filepath.Dir(s.dest), ".osbc-prev-"+s.name)
	_ = os.Remove(prev)
	if fi.Mode().IsRegular() && s.tmp != "" {
		err = os.Link(s.dest, prev)
	} else {
		err = os.Rename(s.dest, prev)
	}
	if err == nil {
		s.backup = prev
	}
	return err
}

// rollback puts every file back as it was, removes the files a failed first install wrote and the
// directories it made, and returns cause (with a note when something could not be put back).
func rollback(steps []step, created []string, cause error) error {
	var stuck []string
	for i := len(steps) - 1; i >= 0; i-- {
		s := steps[i]
		if s.tmp != "" {
			_ = os.Remove(s.tmp)
		}
		switch {
		case s.backup != "":
			// When the installed file was never replaced the backup is a second name for it and rename does
			// nothing, so it is removed afterwards; when the restore fails the backup is the only copy of the
			// old file and is kept.
			if err := restore(s.backup, s.dest); err != nil {
				stuck = append(stuck, s.backup)
				continue
			}
			_ = os.Remove(s.backup)
		case s.done:
			_ = os.Remove(s.dest) // a file this run created
		}
	}
	for i := len(created) - 1; i >= 0; i-- {
		_ = os.Remove(created[i])
	}
	if len(stuck) > 0 {
		return fmt.Errorf("%w (rolled back, except that the old files are kept as %v: move each back over its destination)", cause, stuck)
	}
	return fmt.Errorf("%w (nothing was changed)", cause)
}

// ensureDirs makes sure each directory on rel below root exists as a real directory (not a symlink) that
// only its owner may write, creating missing ones with a fixed mode whatever the umask. It returns the
// directories it created.
func ensureDirs(root, rel string) ([]string, error) {
	var created []string
	cur := root
	for _, part := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		switch {
		case err == nil:
			if !fi.IsDir() { // Lstat: a symlink is not a directory here
				return created, fmt.Errorf("deploy: %s is not a plain directory", cur)
			}
			if fi.Mode().Perm()&0o022 != 0 {
				return created, fmt.Errorf("deploy: %s is writable by group or others", cur)
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != dirUID() {
				return created, fmt.Errorf("deploy: %s is not owned by the installer", cur)
			}
		case errors.Is(err, os.ErrNotExist):
			if err := os.Mkdir(cur, dirMode); err != nil { //nolint:gosec // system config directory, world readable by design
				return created, fmt.Errorf("deploy: %w", err)
			}
			created = append(created, cur)
			if err := os.Chmod(cur, dirMode); err != nil { //nolint:gosec // see above
				return created, fmt.Errorf("deploy: %w", err)
			}
		default:
			return created, fmt.Errorf("deploy: %w", err)
		}
	}
	return created, nil
}

// sweep removes temporary files an interrupted run left in dir.
func sweep(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		// Only new-content files: a backup is a hard link that keeps the old file's (old) modification time, so its
		// age says nothing, and the next run replaces it anyway.
		if !strings.HasPrefix(e.Name(), ".osbc-tmp-") {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && time.Since(fi.ModTime()) > staleAfter {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// same reports whether dest is a regular file (not a symlink) owned by the installer, with exactly this
// content and mode. A file the service user owns is replaced even when the content matches, so the service
// cannot keep write access to its own configuration.
func same(root, dest, name, content string) bool {
	fi, err := os.Lstat(dest)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != modeOf(name) {
		return false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != fileUID() {
		return false
	}
	if g := targets[name].group; g != "" && os.Geteuid() == 0 && filepath.Clean(root) == groupRoot && !hasGroup(fi, g) { // the group is the one the file is meant for
		return false
	}
	have, err := os.ReadFile(dest) //nolint:gosec // fixed install path
	return err == nil && bytes.Equal(have, []byte(content))
}

// syncDir makes the renames in dir durable; best effort, the files are already in place.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil { //nolint:gosec // fixed install path
		_ = d.Sync()
		_ = d.Close()
	}
}

// writeTemp writes content to a new file in dir with the final mode, whatever the umask.
func writeTemp(root, dir, name, content string) (string, error) {
	f, err := os.CreateTemp(dir, ".osbc-tmp-*")
	if err != nil {
		return "", fmt.Errorf("deploy: %w", err)
	}
	tmp := f.Name()
	fail := func(err error) (string, error) {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("deploy: %w", err)
	}
	if _, err := f.WriteString(content); err != nil {
		return fail(err)
	}
	// the group first, then the mode: the new file is 0600 until it is the group's, so no process of the installer's own group can open it in between
	if g := targets[name].group; g != "" && filepath.Clean(root) == groupRoot {
		if err := setGroup(f, g); err != nil {
			return fail(fmt.Errorf("the group %s: %w", g, err))
		}
	}
	if err := f.Chmod(modeOf(name)); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("deploy: %w", err)
	}
	return tmp, nil
}

// RepairState makes the file of the quiesce state one the signalling service can start on: a missing one, or one that is not a whole
// table (damaged, or not a regular file), becomes the table that takes calls; a good one keeps its content and gets its mode and
// owner back. replaced is true when a state that was there was thrown away. It does nothing without the directory of the tables.
// A link is replaced, never written through.
func RepairState(root string) (replaced bool, err error) {
	const name = "maint.dbtext"
	dir := filepath.Dir(targets[name].path)
	if _, err := os.Lstat(filepath.Join(root, dir)); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if _, err := ensureDirs(root, filepath.ToSlash(dir)); err != nil { // refuses a directory someone else could write
		return false, err
	}
	dest := filepath.Join(root, targets[name].path)
	content, err := render.MaintenanceTable(0)
	if err != nil {
		return false, fmt.Errorf("deploy: %w", err)
	}
	unlock, err := lockFile(root, stateLock, lockWait)
	if err != nil {
		return false, err
	}
	defer unlock()
	fi, err := os.Lstat(dest)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return false, fmt.Errorf("deploy: %w", err)
	case fi.Mode().IsRegular() && fi.Size() <= maxInstalled:
		b, err := os.ReadFile(dest) //nolint:gosec // a path of the install table
		if err != nil {
			return false, fmt.Errorf("deploy: %w", err)
		}
		if render.ValidMaintenanceTable(string(b)) {
			// never written again: writing back what was just read could undo a quiesce or a resume made in between
			return false, restoreOwnership(dest, fi)
		}
		replaced = true
	case fi.IsDir(): // a rename cannot replace it
		if err := os.Rename(dest, fmt.Sprintf("%s.damaged-%d", dest, time.Now().UnixNano())); err != nil {
			return false, fmt.Errorf("deploy: %w", err)
		}
		replaced = true
	default:
		replaced = true
	}
	if err := replaceState(root, content); err != nil {
		return false, err
	}
	return replaced, nil
}

// restoreOwnership gives a good state file its mode and owner back, leaving its content alone.
func restoreOwnership(dest string, fi os.FileInfo) error {
	if fi.Mode().Perm() != fileMode {
		if err := os.Chmod(dest, fileMode); err != nil {
			return fmt.Errorf("deploy: %w", err)
		}
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != fileUID() {
		if err := os.Lchown(dest, fileUID(), -1); err != nil {
			return fmt.Errorf("deploy: %w", err)
		}
	}
	return nil
}
