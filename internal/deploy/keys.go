// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// allowedGIDs is the groups a group-readable key may belong to: root, the installer's own group and the service's (kamailio).
// Any other group would let its members read the private key.
var allowedGIDs = func() []int {
	gids := []int{0, os.Getegid()}
	if g, err := user.LookupGroup("kamailio"); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			gids = append(gids, n)
		}
	}
	return gids
}

// CheckKeyFiles refuses a configuration whose TLS private keys are not safe to hand to the service. Every key file named by a TLS
// context (a path in the configuration, found under root) must exist, be a regular file and not a symlink (a link could be
// repointed at another file between this check and the service reading it), be owned by the user running the installer, not be
// reachable by others or writable by the group, and, if the group can read it, belong to root, the installer's group or the
// service's. Every directory on the way must be a real directory (no symlink), owned by that user and not writable by the group or
// others, because whoever can write the directory can swap the key after this check. It runs before anything is installed, so a
// bad key stops the change instead of reaching a running service. A key replaced after the check is not caught.
func CheckKeyFiles(root string, c config.Config) error {
	for _, ctx := range c.TLSContexts {
		if ctx.PrivateKeyFile == "" {
			continue
		}
		rel := strings.TrimPrefix(filepath.Clean(ctx.PrivateKeyFile), string(filepath.Separator))
		dir := root
		parts := strings.Split(filepath.Dir(rel), string(filepath.Separator))
		for _, part := range parts {
			dir = filepath.Join(dir, part)
			if err := checkKeyDir(ctx.Name, dir, strings.TrimPrefix(dir, root)); err != nil {
				return err
			}
		}
		p := filepath.Join(root, rel)
		fi, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("tls context %q: private key %s: %w", ctx.Name, ctx.PrivateKeyFile, err)
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("tls context %q: private key %s is a symlink", ctx.Name, ctx.PrivateKeyFile)
		case !fi.Mode().IsRegular():
			return fmt.Errorf("tls context %q: private key %s is not a regular file", ctx.Name, ctx.PrivateKeyFile)
		case fi.Mode().Perm()&0o007 != 0:
			return fmt.Errorf("tls context %q: private key %s (mode %04o) can be read, written or run by others; use 0640 or 0600", ctx.Name, ctx.PrivateKeyFile, fi.Mode().Perm())
		case fi.Mode().Perm()&0o020 != 0:
			return fmt.Errorf("tls context %q: private key %s (mode %04o) can be written by its group", ctx.Name, ctx.PrivateKeyFile, fi.Mode().Perm())
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != fileUID() {
			return fmt.Errorf("tls context %q: private key %s has the wrong owner (want uid %d)", ctx.Name, ctx.PrivateKeyFile, fileUID())
		}
		if fi.Mode().Perm()&0o040 != 0 && !gidAllowed(int(st.Gid)) {
			return fmt.Errorf("tls context %q: private key %s is readable by its group (gid %d), which is not root's, the installer's or the service's", ctx.Name, ctx.PrivateKeyFile, st.Gid)
		}
	}
	return nil
}

func gidAllowed(gid int) bool {
	for _, g := range allowedGIDs() {
		if g == gid {
			return true
		}
	}
	return false
}

// checkKeyDir refuses a directory on the way to a key that is a symlink, owned by someone else, or writable by the group or others.
func checkKeyDir(ctxName, dir, shown string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("tls context %q: directory %s: %w", ctxName, shown, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("tls context %q: directory %s is a symlink or not a directory", ctxName, shown)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("tls context %q: directory %s (mode %04o) can be written by its group or by others", ctxName, shown, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != dirUID() {
		return fmt.Errorf("tls context %q: directory %s has the wrong owner (want uid %d)", ctxName, shown, dirUID())
	}
	return nil
}
