// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// findOrphans lists the srv-* folders of the spool that belong to no configured server (a server that was removed from the configuration, or
// written in another form): they hold events nobody will send.
func (s *Spool) findOrphans() {
	known := map[string]bool{}
	for _, q := range s.qs {
		known[filepath.Base(q.dir)] = true
	}
	ents, err := os.ReadDir(s.root)
	if err != nil {
		return
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), "srv-") && !known[e.Name()] {
			out = append(out, e.Name())
		}
	}
	s.orphanMu.Lock()
	s.orphans = out
	s.orphanMu.Unlock()
}

// sweepDir removes the regular files of dir older than age and returns what is left (bytes) and whether the directory is empty. Links and
// anything that is not a regular file are left alone.
func sweepDir(dir string, now time.Time, age time.Duration) (int64, bool) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, false
	}
	var total int64
	empty := true
	for _, e := range ents {
		fi, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil || !fi.Mode().IsRegular() {
			empty = false
			continue
		}
		if now.Sub(fi.ModTime()) > age {
			if os.Remove(filepath.Join(dir, e.Name())) == nil {
				continue
			}
		}
		total += fi.Size()
		empty = false
	}
	return total, empty
}

// sweep drops quarantined events and the files of removed servers' folders once they are past max_age_hours, and counts what remains against the
// spool's cap (quarantine, and the folders of removed servers).
func (s *Spool) sweep(now time.Time) {
	var quar, other int64
	qroot := filepath.Join(s.root, quarantineDir)
	if ents, err := os.ReadDir(qroot); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				n, _ := sweepDir(filepath.Join(qroot, e.Name()), now, s.opt.MaxAge)
				quar += n
			}
		}
	}
	s.orphanMu.Lock()
	for _, name := range slices.Clone(s.orphans) {
		dir := filepath.Join(s.root, name)
		n, empty := sweepDir(dir, now, s.opt.MaxAge)
		if empty && os.Remove(dir) == nil {
			s.orphans = slices.DeleteFunc(s.orphans, func(x string) bool { return x == name })
			continue
		}
		other += n
	}
	s.orphanMu.Unlock()
	s.quarBytes.Store(quar)
	s.extraBytes.Store(quar + other)
}
