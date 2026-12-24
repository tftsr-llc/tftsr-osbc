// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-support makes the encrypted support bundle of this node (docs/SUPPORT-BUNDLE.md). It is the root helper of the management service, started by a systemd
// path unit when a request lies in the spool, and the tool of root and of the console, which works also when the management service does not run.
//
//	osbc-support run    [-spool DIR] [-state DIR] -owner USER     carry out the request that waits (the service)
//	osbc-support clean  [-spool DIR] [-state DIR]                 delete a bundle whose time is over, and what a crash left (the timer)
//	osbc-support list                                             what a bundle holds
//	osbc-support make   [-hours N] [-call-id ID] [-what TEXT] [-when TEXT] [-expected TEXT] [-by NAME]
//	osbc-support status
//	osbc-support copy   -to DIR                                   copy the finished bundle, for example to a USB medium
//	osbc-support delete [-by NAME]
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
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

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/support"
	"github.com/tftsr-llc/tftsr-osbc/internal/support/collect"
	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

// the programs it runs, by absolute path: nothing is found through PATH
var programs = map[string]string{
	"systemctl": "/usr/bin/systemctl", "journalctl": "/usr/bin/journalctl", "ip": "/usr/sbin/ip", "ss": "/usr/sbin/ss", "nft": "/usr/sbin/nft",
	"df": "/usr/bin/df", "ps": "/usr/bin/ps", "rpm": "/usr/bin/rpm",
}

const usageText = `usage: osbc-support list | make | status | copy -to DIR | delete
  make takes: -hours N (the last N hours, default 2), -call-id ID, -what TEXT, -when TEXT, -expected TEXT
`

type tool struct {
	out, errw io.Writer
	euid      int
	now       func() time.Time
	pause     func(time.Duration)
	key       func() (support.PublicKey, error)
}

func main() {
	t := tool{out: os.Stdout, errw: os.Stderr, euid: os.Geteuid(), now: time.Now, pause: time.Sleep, key: support.Key}
	os.Exit(t.run(os.Args[1:]))
}

func (t tool) say(format string, a ...any) { _, _ = fmt.Fprintf(t.out, format+"\n", a...) }

func (t tool) run(args []string) int {
	if len(args) == 0 {
		_, _ = io.WriteString(t.errw, usageText)
		return 2
	}
	fs := flag.NewFlagSet("osbc-support", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := support.Client{Now: t.now}
	fs.StringVar(&c.Spool, "spool", support.DefaultSpool, "")
	fs.StringVar(&c.State, "state", support.DefaultState, "")
	fs.StringVar(&c.Run, "running", support.DefaultRun, "")
	owner, by, to, hours := fs.String("owner", "osbc", ""), fs.String("by", "root on the console", ""), fs.String("to", "", ""), fs.Int("hours", int(support.DefaultWindow/time.Hour), "")
	r := support.Request{Action: support.ActionMake}
	fs.StringVar(&r.CallID, "call-id", "", "")
	fs.StringVar(&r.What, "what", "", "")
	fs.StringVar(&r.When, "when", "", "")
	fs.StringVar(&r.Expected, "expected", "", "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		_, _ = io.WriteString(t.errw, usageText)
		return 2
	}
	if args[0] != "list" && t.euid != 0 {
		_, _ = fmt.Fprintln(t.errw, "osbc-support: this is run as root")
		return 1
	}
	r.By = *by
	var err error
	switch args[0] {
	case "run":
		err = t.serve(c, *owner)
	case "clean":
		err = collect.Clean(c.Spool, c.State, collect.Env{Now: t.now})
	case "list":
		t.list()
	case "make":
		err = t.make(c, r, *hours)
	case "status":
		var st support.Status
		if st, err = c.Status(); err == nil {
			t.status(st)
		}
	case "copy":
		err = t.copy(c, *to)
	case "delete":
		if _, err = c.Ask(support.Request{Action: support.ActionDelete, By: *by}, nil); err == nil {
			t.say("The bundle is being deleted.")
		}
	default:
		_, _ = io.WriteString(t.errw, usageText)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(t.errw, "osbc-support:", strings.TrimPrefix(err.Error(), "support: "))
		return 1
	}
	return 0
}

// serve carries out the request that waits.
func (t tool) serve(c support.Client, owner string) error {
	u, err := user.Lookup(owner)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	key, err := t.key()
	if err != nil {
		return err
	}
	env := collect.Env{Root: "/", Owner: uid, Version: buildinfo.Version, Key: key, Now: t.now, Run: runProgram, Trace: trace.NewClient(trace.SocketPath), TimeService: "127.0.0.1:323", Free: freeBytes,
		Logf: func(f string, a ...any) { t.say(f, a...) }}
	if err := collect.Handle(context.Background(), c.Spool, c.State, env); err != nil && !errors.Is(err, collect.ErrNoRequest) {
		return err
	}
	return nil
}

func freeBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil //nolint:gosec,unconvert // the types differ between systems
}

// runProgram runs one of the programs with a clean environment; what it says of an error is in the error.
func runProgram(ctx context.Context, w io.Writer, program string, args ...string) error {
	p, ok := programs[program]
	if !ok {
		return errors.New("no such program")
	}
	cmd := exec.CommandContext(ctx, p, args...) //nolint:gosec // a fixed program; the arguments are of this package
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER="}
	var says tail
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = w, &says, 5*time.Second
	err := cmd.Run()
	if err != nil {
		err = fmt.Errorf("%s: %w", program, err)
	}
	if s := strings.TrimSpace(says.String()); s != "" && (err != nil || program == "journalctl") {
		return &collect.Said{Err: err, Text: s}
	}
	return err
}

// tail keeps the beginning of what a program says of an error.
type tail struct{ bytes.Buffer }

func (t *tail) Write(p []byte) (int, error) {
	t.Buffer.Write(p[:min(len(p), max(0, 300-t.Len()))])
	return len(p), nil
}

func (t tool) list() {
	t.say("A support bundle holds:")
	for _, p := range support.Contents() {
		mark := ""
		if p.Callers {
			mark = " (*)"
		}
		t.say("  %s%s: %s", p.Title, mark, p.Holds)
	}
	t.say("(*) holds telephone numbers and locations of callers.")
	t.say("Never in it: %s.", strings.Join(support.NeverIn(), ", "))
	t.say("The file is encrypted: only the support of the maker can open it.")
}

func (t tool) make(c support.Client, r support.Request, hours int) error {
	r.To = t.now().UTC()
	r.From = r.To.Add(-time.Duration(hours) * time.Hour)
	id, err := c.Ask(r, nil)
	if err != nil {
		return err
	}
	t.say("The bundle is being made. This takes some minutes at the most, and calls are not disturbed.")
	last, gone := "", 0
	for {
		st, err := c.Status()
		if err != nil {
			return err
		}
		if e, ok := st.EndOf(id); ok && e.State == support.StateFailed {
			if st.State == support.StateDone {
				return fmt.Errorf("%s. The bundle that is here stays", e.Detail)
			}
			return errors.New(e.Detail)
		}
		switch {
		case st.State == support.StateWaiting && st.Detail != "":
			return errors.New(st.Detail)
		case st.State == support.StateRunning && st.Part != last:
			last = st.Part
			t.say("  %s", last)
		case st.State == support.StateDone && st.ID == id:
			t.status(st)
			return nil
		case st.State == support.StateNone, (st.State == support.StateDone || st.State == support.StateFailed) && st.ID != id:
			// for a moment that is so also when the helper has just taken the request and not said so yet
			if gone++; gone > 10 {
				return errors.New("the request was not taken: see the journal of osbc-support.service")
			}
		}
		t.pause(time.Second)
	}
}

func (t tool) status(st support.Status) {
	switch st.State {
	case support.StateNone:
		t.say("There is no support bundle on this SBC.")
		return
	case support.StateDone:
		t.say("%s: %d bytes", st.Name, st.Size)
		t.say("SHA-256 %s", st.SHA256)
		t.say("made by %s, of %s to %s; it is deleted at %s", st.By, st.From.Format(time.RFC3339), st.To.Format(time.RFC3339), st.Expires.Format(time.RFC3339))
		if e := st.Refused(); e != nil {
			t.say("a newer one, asked for by %s at %s, was not made: %s", e.By, e.At.Format(time.RFC3339), e.Detail)
		}
		if st.TestKey {
			t.say("WARNING: this is a development build: its bundles can be opened by anybody.")
		}
		for _, p := range st.Parts {
			for _, n := range p.Notes {
				t.say("  %s: %s", p.ID, n)
			}
		}
	default:
		t.say("%s %s", st.State, strings.TrimSpace(st.Part+" "+st.Detail))
	}
}

// copy copies the finished file into a folder, and reads it there again: a USB medium that is pulled out too early must not go unnoticed.
func (t tool) copy(c support.Client, to string) error {
	if to == "" {
		return errors.New("name the folder: copy -to DIR")
	}
	f, st, err := c.Open()
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	name := filepath.Join(to, st.Name)
	out, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the folder root names
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("there is a file %s already", st.Name)
	}
	if err != nil {
		return errors.New("the file cannot be written there")
	}
	_, err = io.Copy(out, f)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = sameSum(name, st.SHA256)
	}
	if err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("the copy failed: %w", err)
	}
	t.say("%s: SHA-256 %s", st.Name, st.SHA256)
	return nil
}

func sameSum(name, want string) error {
	f, err := os.Open(name) //nolint:gosec // the file just written
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("the copy is not the same as the file")
	}
	return nil
}
