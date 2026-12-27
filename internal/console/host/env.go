// SPDX-License-Identifier: AGPL-3.0-only

// Package host is the root side of the console (docs/CONSOLE.md): it takes one request from the login program over a socket, checks it against the same table, finds out who
// asks and what they may do, writes it to the audit log, and runs one of the functions of this package. A function starts only programs of a fixed list, by absolute path, with
// arguments it makes itself, a clean environment and no shell.
package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// programs is every program the console can start.
//
//nolint:gosec // paths, no credentials
var programs = map[string]string{
	"systemctl": "/usr/bin/systemctl", "journalctl": "/usr/bin/journalctl", "ip": "/usr/sbin/ip", "ss": "/usr/sbin/ss", "nft": "/usr/sbin/nft", "df": "/usr/bin/df",
	"chronyc": "/usr/bin/chronyc", "hwclock": "/usr/sbin/hwclock", "lsblk": "/usr/bin/lsblk", "mount": "/usr/bin/mount", "umount": "/usr/bin/umount",
	"chpasswd": "/usr/sbin/chpasswd", "usermod": "/usr/sbin/usermod", "sshd": "/usr/sbin/sshd", "sysctl": "/usr/sbin/sysctl", "restorecon": "/usr/sbin/restorecon", "osbc-console": console.Program, "osbc-api": "/usr/sbin/osbc-api", "osbc-apply": "/usr/sbin/osbc-apply", "osbc-audit": "/usr/sbin/osbc-audit", "osbc-ha": "/usr/sbin/osbc-ha",
	"osbc-license": "/usr/sbin/osbc-license", "osbc-logdisk": "/usr/sbin/osbc-logdisk", "osbc-logfwd": "/usr/sbin/osbc-logfwd", "osbc-maint": "/usr/sbin/osbc-maint", "osbc-support": "/usr/sbin/osbc-support", "osbc-upgrade": "/usr/sbin/osbc-upgrade",
	"helper": Helper,
}

// Helper is this program itself, for the parts of it that run as another user.
const Helper = "/usr/libexec/osbc-console-helper"

// Proc is a program to run. Out gets its output and its errors.
type Proc struct {
	Prog  string
	Args  []string
	Stdin string
	Out   io.Writer
	// User runs it as this user, without any right of root. NetRaw leaves it the one right to send and read raw packets.
	User   string
	NetRaw bool
	// Actor is the person, for the records the program writes itself.
	Actor string
	// Env are more variables (this package's own, never an operator's).
	Env []string
	// File is given to it as descriptor 3.
	File *os.File
	// Limit ends it (0: ten minutes).
	Limit time.Duration
}

// Env is the machine; the tests put their own in place.
type Env struct {
	// CallsUp is how many calls are up (-1: not known); nil: what the status of the signalling service says.
	CallsUp func() int
	// Leftovers is how many sessions of the media relay without a dialog carry audio; nil: the relay is asked.
	Leftovers func() relay.Leftovers
	Root      string // "/" on the SBC
	Run       func(ctx context.Context, p Proc) error
	Now       func() time.Time
	UID       func(name string) (uid, gid int, err error)
	Record    func(e audit.Event) error
	Users     func() ([]auth.ConsoleUser, error)
	Chown     func(f *os.File, uid, gid int) error
	SetClock  func(t time.Time) error
	// Session is the login the request comes from, as the kernel numbers it ("": not known).
	Session string
	// Answers says whether the web interface answers at an address (nil: it is asked).
	Answers func(ctx context.Context, address string) error
	// Free is the room on the disk of a folder (nil: it is asked).
	Free func(dir string) (uint64, error)

	// The rest is for the tests of this package alone, and has no value on an SBC (TestTheEnvironmentOfAnSBCIsWhole).

	// powerAt is where the tests let the power go, before each change of a file. With it nothing waits for the disk.
	powerAt func(op, path string) error
	// rounds is the work of the passphrase of a backup that is made (0: backupRounds).
	rounds int
	// pauseFor replaces the waits between two tries.
	pauseFor *time.Duration
	// apiWait is how long the web interface has to answer (0: two minutes), watchEvery how often the right to a command that runs is looked at, and replyIn how long a reader may
	// take nothing (0: 5 and 30 seconds).
	apiWait, watchEvery, replyIn time.Duration
}

// NewEnv is the Env of a real SBC.
func NewEnv() *Env {
	e := &Env{Root: "/", Run: run, Now: time.Now, UID: lookup, Chown: (*os.File).Chown, SetClock: setClock}
	e.Record = func(ev audit.Event) error {
		if b, err := json.Marshal(ev); err == nil {
			_, _ = fmt.Fprintf(os.Stderr, "osbc-console: audit %s\n", b) // the journal has every one, also when the folder takes no more
		}
		return spool.Write(e.path(spool.Dir), e.Now(), ev)
	}
	e.Users = func() ([]auth.ConsoleUser, error) {
		uid, _, err := e.UID("osbc")
		if err != nil {
			return nil, err
		}
		return auth.ConsoleUsers(e.path("/var/lib/osbc/auth/auth.json"), uid)
	}
	return e
}

func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) exists(p string) bool {
	_, err := os.Lstat(e.path(p))
	return err == nil
}

func lookup(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, e1 := strconv.Atoi(u.Uid)
	gid, e2 := strconv.Atoi(u.Gid)
	return uid, gid, errors.Join(e1, e2)
}

// output runs a program and gives what it printed.
func (e *Env) output(ctx context.Context, prog string, args ...string) (string, error) {
	var b bytes.Buffer
	err := e.Run(ctx, Proc{Prog: prog, Args: args, Out: &capped{w: &b, left: 4 << 20}, Limit: time.Minute})
	return b.String(), err
}

type capped struct {
	w    io.Writer
	left int
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > c.left {
		p = p[:c.left]
	}
	c.left -= len(p)
	if _, err := c.w.Write(p); err != nil {
		return 0, err
	}
	return n, nil
}

// errExit is a program that ended with a failure; it has said why itself.
var errExit = errors.New("it did not succeed")

func run(ctx context.Context, p Proc) error {
	path, ok := programs[p.Prog]
	if !ok {
		return fmt.Errorf("%q is not a program of the console", p.Prog)
	}
	for _, a := range p.Args {
		if strings.ContainsRune(a, 0) {
			return errors.New("an argument is not valid")
		}
	}
	if fi, err := os.Stat(path); err != nil {
		return fmt.Errorf("this SBC has no %s", p.Prog)
	} else if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is not a program of the system: it is not started", p.Prog)
	}
	if p.Limit == 0 {
		p.Limit = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, p.Limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, p.Args...) //nolint:gosec // a program of the list, with arguments made by this package from checked values
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C", "HOME=/", "TERM=dumb", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	cmd.Env = append(cmd.Env, p.Env...)
	if p.Actor != "" {
		cmd.Env = append(cmd.Env, "SUDO_USER="+p.Actor)
	}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(p.Stdin)
	cmd.Stdout, cmd.Stderr = p.Out, p.Out
	if p.File != nil {
		cmd.ExtraFiles = []*os.File{p.File}
	}
	attr, err := attributes(p)
	if err != nil {
		return err
	}
	cmd.SysProcAttr = attr
	// the whole group ends: a program that starts others does not leave them behind
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return ctx.Err()
	}
	var ex *exec.ExitError
	if errors.As(err, &ex) {
		return errExit
	}
	return err
}

// writeFile puts a file of root's in place, whole or not at all, with this mode and owner. The folder must be root's: a link in it is replaced, never followed.
func (e *Env) writeFile(path string, b []byte, mode os.FileMode, owner string) error {
	p := e.path(path)
	f, err := os.CreateTemp(filepath.Dir(p), ".osbc-console-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	done := false
	defer func() {
		if !done {
			_ = e.remove(tmp)
		}
	}()
	uid, gid := 0, 0
	if owner != "" {
		u, g, _ := strings.Cut(owner, ":")
		if uid, _, err = e.UID(u); err == nil {
			_, gid, err = e.UID(g)
		}
	}
	if err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = e.Chown(f, uid, gid)
	}
	if err == nil {
		err = e.sync(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := e.rename(tmp, p); err != nil {
		return err
	}
	done = true
	e.syncDir(filepath.Dir(p))
	return nil
}

// readFile reads a plain file of at most limit bytes and follows no link.
func (e *Env) readFile(path string, limit int64) ([]byte, error) {
	return readPlain(e.path(path), limit)
}

func readPlain(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // paths of this package, or a checked name on a medium that is mounted without devices
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("there is no file %s: %w", filepath.Base(path), os.ErrNotExist)
	}
	if err != nil {
		return nil, errors.New("the file cannot be opened (a link is not followed)")
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("this is not a plain file")
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("the file is larger than %d bytes", limit)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.New("the file cannot be read")
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("the file is larger than %d bytes", limit)
	}
	return b, nil
}

// chownPath gives a file to "user:group", for the files of the installer. A link is not followed.
func (e *Env) chownPath(path, owner string) error {
	u, g, _ := strings.Cut(owner, ":")
	uid, _, err := e.UID(u)
	if err != nil {
		return err
	}
	_, gid, err := e.UID(g)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a path of the installer
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return e.Chown(f, uid, gid)
}
