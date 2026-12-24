// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// A USB medium is a stranger's: it is mounted for one command only, without programs, devices, set-user-id files and links, only when its file system is one of a few, and a
// file on it is opened by its name in the top folder, as a plain file of a bounded size.

const (
	mediumDir    = "/run/osbc-console/medium"
	releaseLabel = "OSBC_INSTALL"
	espLabel     = "OSBC-EFI"
	espDir       = "/run/osbc-console/esp"
)

type blockDev struct {
	Name     string     `json:"name"`
	Path     string     `json:"path"`
	Type     string     `json:"type"`
	FSType   string     `json:"fstype"`
	Label    string     `json:"label"`
	UUID     string     `json:"uuid"`
	Tran     string     `json:"tran"`
	RM       bool       `json:"rm"`
	Hotplug  bool       `json:"hotplug"`
	Size     int64      `json:"size"`
	Mounts   []string   `json:"mountpoints"`
	Children []blockDev `json:"children"`
}

// all is the disk and everything on it, at any depth.
func (b blockDev) all() []blockDev {
	out := []blockDev{b}
	for _, c := range b.Children {
		out = append(out, c.all()...)
	}
	return out
}

func (e *Env) disks(ctx context.Context) ([]blockDev, error) {
	out, err := e.output(ctx, "lsblk", "--json", "--bytes", "--output", "NAME,PATH,TYPE,FSTYPE,LABEL,UUID,TRAN,RM,HOTPLUG,SIZE,MOUNTPOINTS")
	var l struct {
		Devices []blockDev `json:"blockdevices"`
	}
	if err != nil || json.Unmarshal([]byte(out), &l) != nil {
		return nil, errors.New("the disks cannot be listed")
	}
	return l.Devices, nil
}

func (j *job) media(ctx context.Context) ([]blockDev, error) {
	l, err := j.disks(ctx)
	if err != nil {
		return nil, err
	}
	var found []blockDev
	for _, d := range l {
		if d.Type != "rom" && d.Tran != "usb" && !d.RM && !d.Hotplug {
			continue // a disk of the machine is no medium
		}
		all := append([]blockDev{d}, d.Children...)
		if slices.ContainsFunc(all, func(b blockDev) bool { return slices.ContainsFunc(b.Mounts, func(m string) bool { return m != "" }) }) {
			continue // in use
		}
		for _, b := range all {
			if b.FSType != "" && b.Label != espLabel && strings.HasPrefix(b.Path, "/dev/") && filepath.Clean(b.Path) == b.Path {
				found = append(found, b)
			}
		}
	}
	return found, nil
}

func showMedia(ctx context.Context, j *job) error {
	l, err := j.media(ctx)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		j.say("The SBC sees no USB medium and no disc with a file system.")
	}
	for _, d := range l {
		what := "a medium for files"
		switch {
		case d.Label == releaseLabel && d.FSType == "iso9660":
			what = "a release of OSBC: upgrade verify usb"
		case !canWrite(d) && d.FSType != "iso9660":
			what = "NOT USABLE: format it with FAT32 or exFAT on another computer"
		}
		j.say("%-8s %6d MB  %-8s %-16s %s", d.Name, d.Size>>20, d.FSType, d.Label, what)
	}
	return nil
}

func canWrite(d blockDev) bool { return d.FSType == "vfat" || d.FSType == "exfat" }

func one(l []blockDev, none, many string) (blockDev, error) {
	switch len(l) {
	case 0:
		return blockDev{}, errors.New(none)
	case 1:
		return l[0], nil
	}
	return blockDev{}, errors.New(many)
}

// findRelease is the one medium that has a release. A stick that was written with the ISO shows the file system on the whole disk and on a partition: the disk counts.
func (j *job) findRelease(ctx context.Context) (blockDev, error) {
	l, err := j.media(ctx)
	if err != nil {
		return blockDev{}, err
	}
	var rel []blockDev
	for _, d := range l {
		if d.FSType == "iso9660" && d.Label == releaseLabel && !slices.ContainsFunc(rel, func(o blockDev) bool { return strings.HasPrefix(d.Path, o.Path) }) {
			rel = append(rel, d)
		}
	}
	return one(rel, "there is no medium with a release: write the ISO to a USB medium, or attach it as a disc, and look at show media", "there is more than one medium with a release: remove all but one")
}

// withMedium mounts the medium for as long as f runs.
func (j *job) withMedium(ctx context.Context, d blockDev, readOnly bool, f func(dir string) error) error {
	opts := "nodev,nosuid,noexec"
	switch {
	case readOnly:
		opts = "ro," + opts
	case !canWrite(d):
		return errors.New("the medium cannot be written: use one with FAT32 or exFAT")
	default:
		opts = "rw," + opts
	}
	if d.FSType != "iso9660" {
		opts += ",nosymfollow"
	}
	return j.mounted(ctx, d.Path, d.FSType, opts, mediumDir, f)
}

// mounted mounts a file system for as long as f runs. One that a command left there when it was cut off goes first: otherwise the next medium is mounted over it.
func (e *Env) mounted(ctx context.Context, dev, fstype, opts, at string, f func(dir string) error) (err error) {
	dir := e.path(at)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	umount := func() error {
		return e.Run(context.WithoutCancel(ctx), Proc{Prog: "umount", Args: []string{"--", dir}, Out: io.Discard, Limit: 5 * time.Minute})
	}
	for range 10 {
		if !e.isMounted(dir) {
			break
		}
		if err := umount(); err != nil {
			return errors.New("another medium is still in use: take it out, or restart the SBC")
		}
	}
	if err := e.Run(ctx, Proc{Prog: "mount", Args: []string{"-t", fstype, "-o", opts, "--", dev, dir}, Out: io.Discard, Limit: time.Minute}); err != nil {
		return errors.New("the medium cannot be mounted: it may be damaged")
	}
	defer func() {
		if umount() != nil {
			err = errors.Join(err, errors.New("the medium is still in use: do not remove it"))
		}
	}()
	return f(dir)
}

func (e *Env) isMounted(dir string) bool {
	b, err := os.ReadFile(e.path("/proc/self/mountinfo"))
	if err != nil {
		return false
	}
	for l := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 4 && f[4] == dir {
			return true
		}
	}
	return false
}

func (j *job) filesMedium(ctx context.Context, write bool) (blockDev, error) {
	l, err := j.media(ctx)
	if err != nil {
		return blockDev{}, err
	}
	l = slices.DeleteFunc(l, func(d blockDev) bool {
		return !canWrite(d) && (write || d.FSType != "iso9660" || d.Label == releaseLabel)
	})
	return one(l, "there is no usable USB medium: it needs FAT32 or exFAT (look at show media)", "there is more than one USB medium: remove all but one")
}

// fromUSB reads one file from the top folder of the medium.
func (j *job) fromUSB(ctx context.Context, name string, limit int64) (b []byte, err error) {
	d, err := j.filesMedium(ctx, false)
	if err != nil {
		return nil, err
	}
	err = j.withMedium(ctx, d, true, func(dir string) error {
		b, err = readPlain(filepath.Join(dir, filepath.Base(name)), limit)
		return err
	})
	return b, err
}

// partExt is at the end of the name of a file that is not finished.
const partExt = ".part"

var leftover = regexp.MustCompile(`^osbc-[A-Za-z0-9_.-]{1,200}\.part$`)

// copyLimit is the time for a copy of a size: a slow medium takes 256 KB in a second.
func copyLimit(size int64) time.Duration {
	return 5*time.Minute + time.Duration(size/(256<<10))*time.Second
}

// toUSB copies one file of the SBC to the top folder of the medium. A file that is there is never replaced. It is written under another name and read again after the medium
// was unmounted: until then what is read can come from memory. Only then it gets its name, so that a file with the right name is a whole one. sum is the SHA-256 it must have,
// "" when nobody knows it before.
func (j *job) toUSB(ctx context.Context, name string, r io.Reader, size int64, sum string) error {
	d, err := j.filesMedium(ctx, true)
	if err != nil {
		return err
	}
	ctx, end := context.WithTimeout(ctx, copyLimit(size))
	defer end()
	name = filepath.Base(name)
	if err := j.withMedium(ctx, d, false, func(dir string) error {
		j.removeLeftovers(dir)
		switch _, err := os.Lstat(filepath.Join(dir, name)); {
		case err == nil:
			return fmt.Errorf("there is a file %s on the medium already", name)
		case !errors.Is(err, os.ErrNotExist):
			return errors.New("the medium cannot be read")
		}
		got, err := j.writePart(ctx, filepath.Join(dir, name+partExt), r)
		if err == nil && sum != "" && got != sum {
			_ = os.Remove(filepath.Join(dir, name+partExt))
			err = errors.New("the file was changed meanwhile: try again")
		}
		sum = got
		return err
	}); err != nil {
		return err
	}
	err = j.withMedium(ctx, d, true, func(dir string) error {
		got, err := sumOf(ctx, filepath.Join(dir, name+partExt))
		if err == nil && got != sum {
			err = errNotSame
		}
		return err
	})
	if err != nil {
		_ = j.withMedium(context.WithoutCancel(ctx), d, false, func(dir string) error { return os.Remove(filepath.Join(dir, name+partExt)) })
		if errors.Is(err, errNotSame) {
			return errNotSame
		}
		return fmt.Errorf("the copy could not be checked, so there is none: %w", err)
	}
	// it is whole now: a login that ends here does not leave it with the other name
	if err := j.withMedium(context.WithoutCancel(ctx), d, false, func(dir string) error {
		if err := os.Rename(filepath.Join(dir, name+partExt), filepath.Join(dir, name)); err != nil {
			return errors.New("the medium cannot be written")
		}
		f, err := os.Open(dir) //nolint:gosec // the medium
		if err != nil {
			return errors.New("the medium cannot be read")
		}
		defer func() { _ = f.Close() }()
		if err := j.sync(f); err != nil {
			return errors.New("the medium did not take the name of the file")
		}
		return nil
	}); err != nil {
		return fmt.Errorf("the file was not written: %w", err)
	}
	j.found("sha256", sum)
	j.say("Written: %s\nSHA-256  %s\nThe medium can be removed.", name, sum)
	return nil
}

var errNotSame = errors.New("what is on the medium is not what was written: use another medium")

// removeLeftovers removes what a copy left that was cut off.
func (j *job) removeLeftovers(dir string) {
	l, _ := os.ReadDir(dir)
	for _, e := range l {
		if e.Type().IsRegular() && leftover.MatchString(e.Name()) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// writePart writes a new file and gives its SHA-256. It writes to the medium every few MB: so a slow one is ended soon after ctx is, and one that is full or was taken out is seen
// at once.
func (j *job) writePart(ctx context.Context, p string, r io.Reader) (string, error) {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // a checked name on the medium
	if err != nil {
		return "", errors.New("the medium cannot be written")
	}
	h := sha256.New()
	w := io.MultiWriter(f, h)
	for err == nil {
		if err = ctx.Err(); err != nil {
			break
		}
		if _, err = io.CopyN(w, r, 4<<20); err == nil {
			err = j.sync(f)
		}
	}
	if errors.Is(err, io.EOF) {
		err = j.sync(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(p)
		return "", fmt.Errorf("the file was not written: %w", said(err))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// said is an error of a copy in the words of an operator: without the folder of the system in it.
func said(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("the medium is too slow")
	case errors.Is(err, context.Canceled):
		return errors.New("it was ended")
	case errors.Is(err, syscall.ENOSPC):
		return errors.New("the medium is full")
	}
	return errors.New("the medium does not take it: it may be damaged, or was taken out")
}

func sumOf(ctx context.Context, p string) (string, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a checked name on the medium
	if err != nil {
		return "", errors.New("the medium does not have the file")
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	for err == nil {
		if err = ctx.Err(); err == nil {
			_, err = io.CopyN(h, f, 4<<20)
		}
	}
	if !errors.Is(err, io.EOF) {
		return "", said(err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// fileName is a name for a file on a medium: what it is, the host and the time.
func (j *job) fileName(what, ext string) string {
	h, err := os.Hostname()
	if err != nil {
		h = "sbc"
	}
	h, _, _ = strings.Cut(h, ".")
	h = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return -1
	}, strings.ToLower(h))
	return "osbc-" + what + "-" + h + "-" + j.Now().UTC().Format("20060102-150405") + ext
}
