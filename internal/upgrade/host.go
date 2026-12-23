// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"syscall"
	"time"
)

// ExecTimeouts is how long a program may run; a program that is not named here may run a minute.
var ExecTimeouts = map[string]time.Duration{"env": 45 * time.Minute, "osbc-apply": 5 * time.Minute, "systemctl": 20 * time.Minute, "kamailio": 5 * time.Minute, "rpm": 5 * time.Minute, "osbc-settle": 10 * time.Minute}

// ErrCalls says that the number of calls cannot be known.
var ErrCalls = errors.New("upgrade: the calls cannot be counted")

const (
	maxOutput   = 1 << 20
	maxMounts   = 2 << 20
	maxTreeSize = 64 << 20
	maxTreeN    = 10000
	maxLine     = 400
)

// CleanLine makes one line of journal text out of s: printable ASCII only (anything else becomes ?), cut at max.
func CleanLine(s string, max int) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < max; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b = append(b, c)
	}
	return string(b)
}

// limited keeps at most maxOutput bytes of what a program prints, and says when there was more.
type limited struct {
	b    []byte
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if room := maxOutput - len(l.b); len(p) > room {
		l.b = append(l.b, p[:room]...)
		l.over = true
	} else {
		l.b = append(l.b, p...)
	}
	return len(p), nil
}

// lineWriter turns what a program prints into whole lines of the journal, each clean and each with the name of the program in front: what a program prints
// (and it can print what an attacker put in a document) cannot make a line that looks like one of this tool's own.
type lineWriter struct {
	out    io.Writer
	prefix string
	part   []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.part = append(w.part, p...)
	for {
		i := bytes.IndexByte(w.part, '\n')
		if i < 0 {
			break
		}
		w.emit(w.part[:i])
		w.part = w.part[i+1:]
	}
	if len(w.part) > 4*maxLine { // a line that never ends
		w.emit(w.part)
		w.part = nil
	}
	return len(p), nil
}

func (w *lineWriter) emit(l []byte) {
	_, _ = fmt.Fprintln(w.out, w.prefix+CleanLine(string(l), maxLine))
}

func (w *lineWriter) flush() {
	if len(w.part) > 0 {
		w.emit(w.part)
		w.part = nil
	}
}

// RunInput is a Run that is also given the bytes for the standard input of the program.
type RunInput func(name string, input []byte, args ...string) ([]byte, error)

// ExecRun is the Run of a real host: it runs only the programs of the list, by the path the list gives, never through a shell, with an environment of its own
// (no variable of the caller reaches a program), a limit on the time and on the output, and in a process group of its own that is ended whole on a timeout. The
// package manager is run only as `env SYSTEMD_OFFLINE=1 dnf ...` (or rpm), and gets exactly that variable. What a program prints to its error output goes to stderr
// (the journal) as clean, prefixed lines.
func ExecRun(programs map[string]string, stderr io.Writer) Run {
	run := ExecRunInput(programs, stderr)
	return func(name string, args ...string) ([]byte, error) { return run(name, nil, args...) }
}

// ExecRunInput is ExecRun for a program that reads its input from the standard input.
func ExecRunInput(programs map[string]string, stderr io.Writer) RunInput {
	if stderr == nil {
		stderr = io.Discard
	}
	return func(name string, input []byte, args ...string) ([]byte, error) {
		prog, ok := programs[name]
		if !ok {
			return nil, fmt.Errorf("upgrade: %q is not a program of this tool", shorten(name))
		}
		env := []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C"}
		if name == "env" {
			if len(args) < 2 || args[0] != "SYSTEMD_OFFLINE=1" || args[1] != "dnf" && args[1] != "rpm" || programs[args[1]] == "" {
				return nil, errors.New("upgrade: env is run only for the package manager, with SYSTEMD_OFFLINE=1")
			}
			prog, args, env = programs[args[1]], args[2:], append(env, "SYSTEMD_OFFLINE=1")
		}
		limit := ExecTimeouts[name]
		if limit == 0 {
			limit = time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		cmd := exec.CommandContext(ctx, prog, args...) //nolint:gosec // a program of the list, with arguments built by this package
		cmd.Env = env
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // the program and everything it started
		cmd.WaitDelay = time.Second
		if input != nil {
			cmd.Stdin = bytes.NewReader(input)
		}
		out := &limited{}
		lw := &lineWriter{out: stderr, prefix: "osbc-upgrade: " + CleanLine(name, 40) + ": "}
		cmd.Stdout, cmd.Stderr = out, lw
		err := cmd.Run()
		lw.flush()
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("upgrade: %s did not end in time", shorten(name))
			}
			return out.b, fmt.Errorf("upgrade: %s failed: %w", shorten(name), err) // with what it said: a check that finds something fails
		}
		if out.over {
			return nil, fmt.Errorf("upgrade: %s printed too much", shorten(name))
		}
		return out.b, nil
	}
}

// FlockFile takes an exclusive lock on a file of ours without waiting, and gives it up when the process ends or unlock runs.
func FlockFile(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600) //nolint:gosec // a lock file in the state folder
	if err != nil {
		return nil, errors.New("upgrade: the lock cannot be opened")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits
		_ = f.Close()
		return nil, errors.New("upgrade: another upgrade is running")
	}
	return func() { _ = f.Close() }, nil
}

// ReadMountinfo reads the mounts of this process (a file of the kernel, bounded).
func ReadMountinfo(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // /proc/self/mountinfo, or a test file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxMounts+1))
	if err != nil || len(b) > maxMounts {
		return nil, errors.New("upgrade: the mounts cannot be read")
	}
	return b, nil
}

// FreeBytes is what an unprivileged writer could still write in the file system of dir.
func FreeBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil //nolint:gosec // sizes of a file system
}

// deviceOf is the file system a path is on.
var deviceOf = defaultDeviceOf

func defaultDeviceOf(p string) (uint64, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no device")
	}
	return uint64(st.Dev), nil //nolint:gosec // a device number
}

// SaveTree copies a folder of plain files and folders, with their modes and owners, into dst (a folder of ours, replaced). The folder belongs to a less
// trusted user who can change it at any moment, so it is walked through its opened handle (no link in it is followed, and nothing escapes it), only files and
// folders with the owner of the folder and no other name elsewhere are taken, and a pipe or anything else is refused. A failed save leaves no half copy.
func SaveTree(src, dst string) error {
	fi, err := os.Lstat(src)
	if err != nil || !fi.IsDir() {
		return errors.New("upgrade: the folder cannot be read")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("upgrade: the folder cannot be read")
	}
	return saveTree(src, dst, st.Uid)
}

func saveTree(src, dst string, owner uint32) error {
	r, err := os.OpenRoot(src)
	if err != nil {
		return errors.New("upgrade: the folder cannot be read")
	}
	defer func() { _ = r.Close() }()
	tmp := dst + ".new"
	_ = os.RemoveAll(tmp)
	n, size := 0, int64(0)
	if err := copyFromRoot(r, ".", tmp, owner, &n, &size); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	_ = os.RemoveAll(dst)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.RemoveAll(tmp)
		return errors.New("upgrade: the copy cannot be kept")
	}
	_ = syncDir(filepath.Dir(dst))
	return nil
}

func copyFromRoot(r *os.Root, rel, dst string, owner uint32, n *int, size *int64) error {
	fi, err := r.Lstat(rel)
	if err != nil || !fi.IsDir() {
		return errors.New("upgrade: the folder cannot be read")
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		return errors.New("upgrade: the copy cannot be made")
	}
	d, err := r.Open(rel)
	if err != nil {
		return errors.New("upgrade: the folder cannot be read")
	}
	ents, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return errors.New("upgrade: the folder cannot be read")
	}
	for _, e := range ents {
		if *n++; *n > maxTreeN {
			return errors.New("upgrade: the folder has too many entries")
		}
		sp, dp := path.Join(rel, e.Name()), filepath.Join(dst, e.Name())
		li, err := r.Lstat(sp)
		if err != nil {
			return errors.New("upgrade: the folder cannot be read")
		}
		st, ok := li.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != owner {
			return fmt.Errorf("upgrade: %q is not owned by the owner of the folder", shorten(e.Name()))
		}
		switch {
		case li.IsDir():
			if err := copyFromRoot(r, sp, dp, owner, n, size); err != nil {
				return err
			}
		case li.Mode().IsRegular():
			if st.Nlink != 1 {
				return fmt.Errorf("upgrade: %q has another name elsewhere", shorten(e.Name()))
			}
			if *size += li.Size(); *size > maxTreeSize {
				return errors.New("upgrade: the folder is too big")
			}
			if err := copyFileFrom(r, sp, dp, li); err != nil {
				return err
			}
		default:
			return fmt.Errorf("upgrade: %q is not a plain file or folder", shorten(e.Name()))
		}
	}
	return setOwnerAndMode(dst, fi)
}

func copyFileFrom(r *os.Root, src, dst string, li os.FileInfo) error {
	in, err := r.OpenFile(src, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errors.New("upgrade: a file cannot be read")
	}
	defer func() { _ = in.Close() }()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
		return errors.New("upgrade: a file changed while it was copied")
	}
	return writeCopy(in, dst, li)
}

func writeCopy(in io.Reader, dst string, li os.FileInfo) error {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // in a copy we are making in a folder of ours
	if err != nil {
		return errors.New("upgrade: the copy cannot be made")
	}
	n, err := io.Copy(out, io.LimitReader(in, li.Size()+1))
	if err == nil && n != li.Size() {
		err = errors.New("changed")
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.New("upgrade: a file changed while it was copied")
	}
	return setOwnerAndMode(dst, li)
}

func setOwnerAndMode(p string, fi os.FileInfo) error {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if err := os.Lchown(p, int(st.Uid), int(st.Gid)); err != nil && !errors.Is(err, syscall.EPERM) {
			return errors.New("upgrade: the owner cannot be kept")
		}
	}
	if err := os.Chmod(p, fi.Mode().Perm()); err != nil { //nolint:gosec // the mode the original had, without setuid, setgid and sticky
		return errors.New("upgrade: the mode cannot be kept")
	}
	return nil
}

// RestoreTree makes dst the saved tree again (what was added since is gone). The tree is built in work, a folder only root can use and on the file system of
// dst's folder, and put in place with renames: nothing is ever built, chowned or changed in the folder of the service user, where a link could be swapped in
// at any moment (a rename replaces a link, it does not follow it).
func RestoreTree(saved, dst, work string) error {
	if fi, err := os.Lstat(saved); err != nil || !fi.IsDir() {
		return errors.New("upgrade: there is no saved copy to restore")
	}
	a, err1 := deviceOf(work)
	b, err2 := deviceOf(filepath.Dir(dst))
	if err1 != nil || err2 != nil || a != b {
		return errors.New("upgrade: the work folder is not on the file system of the folder to restore")
	}
	base := filepath.Base(dst)
	tmp, old := filepath.Join(work, base+".restore"), filepath.Join(work, base+".old")
	_ = os.RemoveAll(tmp)
	_ = os.RemoveAll(old)
	n, size := 0, int64(0)
	if err := copyTree(saved, tmp, &n, &size); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	moved := false
	if _, err := os.Lstat(dst); err == nil {
		if err := os.Rename(dst, old); err != nil {
			_ = os.RemoveAll(tmp)
			return errors.New("upgrade: the folder cannot be replaced")
		}
		moved = true
	}
	if err := os.Rename(tmp, dst); err != nil {
		if moved {
			_ = os.Rename(old, dst)
		}
		_ = os.RemoveAll(tmp)
		return errors.New("upgrade: the folder cannot be replaced")
	}
	_ = os.RemoveAll(old)
	_ = syncDir(filepath.Dir(dst))
	return nil
}

// copyTree copies a tree that only root can change (the saved copy).
func copyTree(src, dst string, n *int, size *int64) error {
	fi, err := os.Lstat(src)
	if err != nil || !fi.IsDir() {
		return errors.New("upgrade: the folder cannot be read")
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		return errors.New("upgrade: the copy cannot be made")
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		return errors.New("upgrade: the folder cannot be read")
	}
	for _, e := range ents {
		if *n++; *n > maxTreeN {
			return errors.New("upgrade: the folder has too many entries")
		}
		sp, dp := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		li, err := os.Lstat(sp)
		if err != nil {
			return errors.New("upgrade: the folder cannot be read")
		}
		switch {
		case li.IsDir():
			if err := copyTree(sp, dp, n, size); err != nil {
				return err
			}
		case li.Mode().IsRegular():
			if *size += li.Size(); *size > maxTreeSize {
				return errors.New("upgrade: the folder is too big")
			}
			in, err := os.OpenFile(sp, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the saved copy, a folder of ours
			if err != nil {
				return errors.New("upgrade: a file cannot be read")
			}
			err = writeCopy(in, dp, li)
			_ = in.Close()
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("upgrade: %q is not a plain file or folder", shorten(e.Name()))
		}
	}
	return setOwnerAndMode(dst, fi)
}

// DrainCalls waits until there are no calls, up to limit. An unknown number of calls is an error (ErrCalls), never none. None must be found twice in a row: a call
// that was let in just before the quiesce has no dialog for a moment.
func DrainCalls(count func() (int, error), now func() time.Time, sleep func(time.Duration), limit time.Duration) error {
	end := now().Add(limit)
	none := false
	for {
		n, err := count()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrCalls, err)
		}
		if n == 0 && none {
			return nil
		}
		none = n == 0
		if n > 0 && !now().Before(end) {
			return fmt.Errorf("upgrade: %d calls are still up", n)
		}
		sleep(5 * time.Second)
	}
}
