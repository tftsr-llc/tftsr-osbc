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
var ErrStartFile = errors.New("that file decides how the management service starts: it is changed in the console of the SBC (certificate, network web-address), not here")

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
	paths = append(paths, argPaths(args)...)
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

// argPaths is every path the arguments file could name, as systemd reads it: a line goes on after a backslash, quotes and backslashes are taken out, and the value is
// split on white space. The words of the file as it is written are looked at too. A relative one starts in /, where the service starts; what is no path matches no
// file.
func argPaths(args string) []string {
	joined := strings.ReplaceAll(args, "\\\n", "")
	bare := strings.NewReplacer("\\", "", `"`, "", "'", "").Replace(joined)
	words := strings.Fields(bare)
	words = append(words, strings.FieldsFunc(args, func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'\\", r) })...)
	var out []string
	for _, w := range words {
		for { // the word, and what follows each = of it (NAME=value, -flag=value)
			if w != "" {
				out = append(out, filepath.Join("/", w))
			}
			_, rest, ok := strings.Cut(w, "=")
			if !ok {
				break
			}
			w = rest
		}
	}
	return out
}

// readArgs reads the arguments file; a host that has none yet has no arguments.
func readArgs(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // a fixed name in a folder that only root writes
	if errors.Is(err, fs.ErrNotExist) {
		if _, lerr := os.Lstat(path); !errors.Is(lerr, fs.ErrNotExist) { // a link to nowhere, or a folder that cannot be looked at
			return "", errors.New("the name is there and what it stands for is not")
		}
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
