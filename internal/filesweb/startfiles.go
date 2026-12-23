// SPDX-License-Identifier: AGPL-3.0-only

package filesweb

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// The files that decide how the management service starts. They are the host operator's: whoever may put files through the web interface could otherwise take the
// forwarding of the audit log out of the arguments, open the access list, or stop the service from starting, and make it so with a restart.
const argsFile = "osbc-api.conf"

var startFiles = []string{argsFile, "api.key", "api.crt"}

// ErrStartFile is what the operator reads who wants to change one.
var ErrStartFile = errors.New("that file decides how the management service starts: it is changed on the host (docs/OPERATIONS.md), not here")

// StartFile says whether a name is one of these, whatever its case. The helper also refuses the files that the arguments of the service name (guardStart).
func StartFile(area, name string) bool {
	return area == AreaChannels && slices.ContainsFunc(startFiles, func(s string) bool { return strings.EqualFold(s, name) })
}

// guardStart refuses a file of an area that decides how the management service starts: one of startFiles, or one its arguments name (its certificate under another
// name, the files of the audit collector). The files are compared as files and not only by name, so that a link or another spelling of the path makes no
// difference. Arguments that are there and cannot be read refuse everything.
func guardStart(env Env, area, dir, name string) error {
	if StartFile(area, name) {
		return ErrStartFile
	}
	api, ok := env.Areas[AreaChannels]
	if !ok {
		return nil
	}
	args, err := readArgs(filepath.Join(api, argsFile))
	if err != nil {
		return errors.New("the arguments of the management service cannot be read, so no file is changed")
	}
	target := filepath.Join(dir, name)
	at, err := os.Stat(target)
	if err != nil {
		at = nil // a new file
	}
	var paths []string
	for _, s := range startFiles {
		paths = append(paths, filepath.Join(api, s))
	}
	// systemd splits the value on white space; quotes and the = of -flag=value are cut too, and what is no path matches nothing
	for _, w := range strings.FieldsFunc(args, func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'=\\", r) }) {
		if filepath.IsAbs(w) {
			paths = append(paths, filepath.Clean(w))
		}
	}
	for _, p := range paths {
		if strings.EqualFold(p, target) {
			return ErrStartFile
		}
		if at != nil {
			if fi, err := os.Stat(p); err == nil && os.SameFile(fi, at) {
				return ErrStartFile
			}
		}
	}
	return nil
}

// readArgs reads the arguments file; a host that has none yet has no arguments.
func readArgs(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // a fixed name in a folder that only root writes
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > MaxContent {
		return "", errors.New("not a plain file of a size that is read")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxContent))
	return string(b), err
}
