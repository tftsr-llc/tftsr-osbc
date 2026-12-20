// SPDX-License-Identifier: AGPL-3.0-only

package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// ExecTimeouts is how long a program may run; a program that is not named here may run a minute.
var ExecTimeouts = map[string]time.Duration{"env": 45 * time.Minute, "osbc-render": 2 * time.Minute, "systemctl": 5 * time.Minute}

const (
	maxOutput   = 1 << 20
	maxMounts   = 2 << 20
	maxTreeSize = 64 << 20
	maxTreeN    = 10000
)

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

// ExecRun is the Run of a real host: it runs only the programs of the list, by the path the list gives, never through a shell, with an environment of its own
// (no variable of the caller reaches a program), a limit on the time and on the output. The package manager is run only as `env SYSTEMD_OFFLINE=1 dnf ...`,
// and gets exactly that variable. What a program writes to its error output goes to stderr (the journal).
func ExecRun(programs map[string]string, stderr io.Writer) Run {
	if stderr == nil {
		stderr = io.Discard
	}
	return func(name string, args ...string) ([]byte, error) {
		path, ok := programs[name]
		if !ok {
			return nil, fmt.Errorf("upgrade: %q is not a program of this tool", shorten(name))
		}
		env := []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C"}
		if name == "env" {
			dnf, ok := programs["dnf"]
			if !ok || len(args) < 2 || args[0] != "SYSTEMD_OFFLINE=1" || args[1] != "dnf" {
				return nil, errors.New("upgrade: env is run only for the package manager, with SYSTEMD_OFFLINE=1")
			}
			path, args, env = dnf, args[2:], append(env, "SYSTEMD_OFFLINE=1")
		}
		limit := ExecTimeouts[name]
		if limit == 0 {
			limit = time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // a program of the list, with arguments built by this package
		cmd.Env = env
		cmd.WaitDelay = time.Second
		out := &limited{}
		cmd.Stdout, cmd.Stderr = out, stderr
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("upgrade: %s did not end in time", shorten(name))
			}
			return nil, fmt.Errorf("upgrade: %s failed: %w", shorten(name), err)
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

// SaveTree copies a folder of plain files and folders, with their modes and owners, to dst (replacing it). A link or a file of another kind is refused: what is
// saved is what is restored. A failed save leaves no half copy.
func SaveTree(src, dst string) error { return replaceWithCopy(src, dst, ".new") }

// RestoreTree makes dst the saved tree again: what was added since is gone.
func RestoreTree(saved, dst string) error {
	if fi, err := os.Lstat(saved); err != nil || !fi.IsDir() {
		return errors.New("upgrade: there is no saved copy to restore")
	}
	return replaceWithCopy(saved, dst, ".restore")
}

func replaceWithCopy(src, dst, suffix string) error {
	tmp, old := dst+suffix, dst+".old"
	_ = os.RemoveAll(tmp)
	n, size := 0, int64(0)
	if err := copyTree(src, tmp, &n, &size); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	_ = os.RemoveAll(old)
	if _, err := os.Lstat(dst); err == nil {
		if err := os.Rename(dst, old); err != nil {
			_ = os.RemoveAll(tmp)
			return errors.New("upgrade: the folder cannot be replaced")
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Rename(old, dst)
		_ = os.RemoveAll(tmp)
		return errors.New("upgrade: the folder cannot be replaced")
	}
	_ = os.RemoveAll(old)
	_ = syncDir(filepath.Dir(dst))
	return nil
}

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
			if err := copyFile(sp, dp, li); err != nil {
				return err
			}
		default:
			return fmt.Errorf("upgrade: %q is not a plain file or folder", shorten(e.Name()))
		}
	}
	return setOwnerAndMode(dst, fi)
}

func setOwnerAndMode(path string, fi os.FileInfo) error {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if err := os.Lchown(path, int(st.Uid), int(st.Gid)); err != nil && !errors.Is(err, syscall.EPERM) {
			return errors.New("upgrade: the owner cannot be kept")
		}
	}
	if err := os.Chmod(path, fi.Mode().Perm()); err != nil { //nolint:gosec // the mode the original had
		return errors.New("upgrade: the mode cannot be kept")
	}
	return nil
}

func copyFile(src, dst string, li os.FileInfo) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a file of the tree, checked below
	if err != nil {
		return errors.New("upgrade: a file cannot be read")
	}
	defer func() { _ = in.Close() }()
	if fi, err := in.Stat(); err != nil || !os.SameFile(li, fi) {
		return errors.New("upgrade: a file changed while it was copied")
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // in the copy we are making
	if err != nil {
		return errors.New("upgrade: the copy cannot be made")
	}
	_, err = io.Copy(out, io.LimitReader(in, li.Size()+1))
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.New("upgrade: the copy cannot be made")
	}
	return setOwnerAndMode(dst, li)
}

// DrainCalls waits until there are no calls, up to limit. An unknown number of calls is an error, never none.
func DrainCalls(count func() (int, error), now func() time.Time, sleep func(time.Duration), limit time.Duration) error {
	end := now().Add(limit)
	for {
		n, err := count()
		if err != nil {
			return fmt.Errorf("upgrade: the calls cannot be counted: %w", err)
		}
		if n == 0 {
			return nil
		}
		if !now().Before(end) {
			return fmt.Errorf("upgrade: %d calls are still up", n)
		}
		sleep(5 * time.Second)
	}
}
