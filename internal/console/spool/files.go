// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"cmp"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
	"time"
)

// The files the console makes for a person to take away: captures, and backups encrypted with their passphrase. The helper writes them, the management service only reads them.
const (
	CaptureDir = "/var/lib/osbc-console/captures"
	BackupDir  = "/var/lib/osbc-console/backups"
	FileLife   = 24 * time.Hour
)

var fileName = regexp.MustCompile(`^osbc-(capture|backup)-[a-z0-9-]{0,64}-?[0-9]{8}-[0-9]{6}\.(pcap|osbc)$`)

// File is one of them.
type File struct {
	Name string    `json:"name"`
	Kind string    `json:"kind"` // capture or backup
	Size int64     `json:"size"`
	Made time.Time `json:"made"`
	Ends time.Time `json:"ends"`
}

// Files are the folders, and the user id whose files are believed: root.
type Files struct {
	Captures, Backups string
	Owner             int
}

func (d Files) dirs() map[string]string {
	return map[string]string{"capture": d.Captures, "backup": d.Backups}
}

func (d Files) file(kind string, fi os.FileInfo, now time.Time) (File, bool) {
	m := fileName.FindStringSubmatch(fi.Name())
	st, ok := fi.Sys().(*syscall.Stat_t)
	if m == nil || m[1] != kind || !ok || int(st.Uid) != d.Owner || !fi.Mode().IsRegular() || now.Sub(fi.ModTime()) > FileLife {
		return File{}, false
	}
	return File{Name: fi.Name(), Kind: kind, Size: fi.Size(), Made: fi.ModTime().UTC(), Ends: fi.ModTime().Add(FileLife).UTC()}, true
}

// List gives them, the newest first.
func (d Files) List(now time.Time) ([]File, error) {
	out := []File{}
	for kind, dir := range d.dirs() {
		es, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			fi, err := e.Info()
			if err != nil {
				continue
			}
			if f, ok := d.file(kind, fi, now); ok {
				out = append(out, f)
			}
		}
	}
	slices.SortFunc(out, func(a, b File) int { return cmp.Or(b.Made.Compare(a.Made), cmp.Compare(a.Name, b.Name)) })
	return out, nil
}

// Open opens one by its name.
func (d Files) Open(name string, now time.Time) (*os.File, File, error) {
	m := fileName.FindStringSubmatch(name)
	if m == nil {
		return nil, File{}, os.ErrNotExist
	}
	f, err := os.OpenFile(filepath.Join(d.dirs()[m[1]], name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the name is one of ours, without a slash
	if errors.Is(err, syscall.ELOOP) {                                                                               // a link is none of our files
		return nil, File{}, os.ErrNotExist
	}
	if err != nil {
		return nil, File{}, err
	}
	fi, err := f.Stat()
	if err == nil {
		if x, ok := d.file(m[1], fi, now); ok {
			return f, x, nil
		}
		err = os.ErrNotExist
	}
	return nil, File{}, errors.Join(err, f.Close())
}
