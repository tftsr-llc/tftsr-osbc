// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/support"
	"github.com/tftsr-llc/tftsr-osbc/internal/support/collect"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

type rig struct {
	t            *testing.T
	spool, state string
	out, errw    bytes.Buffer
	pause        func()
}

func newRig(t *testing.T) *rig { return &rig{t: t, spool: t.TempDir(), state: t.TempDir()} }

func (r *rig) run(args ...string) int {
	r.out.Reset()
	r.errw.Reset()
	t := tool{out: &r.out, errw: &r.errw, euid: 0, now: func() time.Time { return now }, pause: func(time.Duration) { r.pause() }, key: support.Key}
	if args[0] != "list" {
		args = append([]string{args[0], "-spool", r.spool, "-state", r.state}, args[1:]...)
	}
	return t.run(args)
}

func (r *rig) status(st support.Status) {
	r.t.Helper()
	b, err := json.Marshal(st)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.state, support.StatusFile), b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// helper stands in for the service: it takes the request and finishes it.
func (r *rig) helper(state string) support.Request {
	r.t.Helper()
	p := filepath.Join(r.spool, support.RequestFile)
	b, err := os.ReadFile(p) //nolint:gosec // in a folder of the test
	if err != nil {
		r.t.Fatal(err)
	}
	req, err := support.ParseRequest(b, now)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		r.t.Fatal(err)
	}
	body := []byte("sealed")
	sum := sha256.Sum256(body)
	if err := os.WriteFile(filepath.Join(r.state, support.BundleFile), body, 0o600); err != nil {
		r.t.Fatal(err)
	}
	r.status(support.Status{State: state, ID: req.ID, Detail: "the reason", Name: "osbc-support-x.osbcsup", Size: 6, SHA256: hex.EncodeToString(sum[:]), Expires: now.Add(time.Hour), TestKey: true})
	return req
}

func TestTheListIsForEverybody(t *testing.T) {
	r := newRig(t)
	if r.run("list") != 0 || !strings.Contains(r.out.String(), "telephone numbers and locations of callers") || !strings.Contains(r.out.String(), "Never in it: passwords") {
		t.Error(r.out.String())
	}
	for _, p := range support.Contents() {
		if !strings.Contains(r.out.String(), p.Title) {
			t.Errorf("no %s", p.Title)
		}
	}
}

func TestOnlyRootMakesOne(t *testing.T) {
	var out, errw bytes.Buffer
	x := tool{out: &out, errw: &errw, euid: 1000, now: time.Now}
	for _, c := range []string{"run", "make", "status", "copy", "delete", "clean"} {
		if x.run([]string{c}) != 1 || !strings.Contains(errw.String(), "root") {
			t.Errorf("%s: %s", c, errw.String())
		}
	}
	if x.run(nil) != 2 || x.run([]string{"list", "x"}) != 2 {
		t.Error("the usage is not shown")
	}
}

func TestABundleIsMadeFromTheConsole(t *testing.T) {
	r := newRig(t)
	var req support.Request
	r.pause = func() { req = r.helper(support.StateDone) }
	if r.run("make", "-hours", "5", "-call-id", "a@b", "-what", "no sound") != 0 {
		t.Fatal(r.errw.String())
	}
	if req.CallID != "a@b" || req.What != "no sound" || req.To.Sub(req.From) != 5*time.Hour || !strings.Contains(r.out.String(), "SHA-256 ") || !strings.Contains(r.out.String(), "WARNING") {
		t.Errorf("%+v %s", req, r.out.String())
	}
	dir := t.TempDir()
	if r.run("copy", "-to", dir) != 0 {
		t.Fatal(r.errw.String())
	}
	if out := r.out.String(); !strings.HasPrefix(out, "osbc-support-x.osbcsup: SHA-256 ") { // no folder of the system is shown
		t.Error(out)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "osbc-support-x.osbcsup")); err != nil || string(b) != "sealed" { //nolint:gosec // in a folder of the test
		t.Errorf("%q %v", b, err)
	}
	if r.run("copy", "-to", dir) != 1 { // a file that is there is not written over
		t.Error("written over")
	}
	r.pause = func() { r.helper(support.StateFailed) }
	if r.run("make") != 1 || !strings.Contains(r.errw.String(), "the reason") {
		t.Errorf("%s", r.errw.String())
	}
	r.pause = func() { // it was refused, and the bundle before it stays
		req := r.helper(support.StateDone)
		r.status(support.Status{State: support.StateDone, ID: "0", Expires: now.Add(time.Hour), Ends: []support.End{{ID: req.ID, By: "root", State: support.StateFailed, Detail: "less than 1 GB"}}})
	}
	if r.run("make") != 1 || !strings.Contains(r.errw.String(), "less than 1 GB. The bundle that is here stays") {
		t.Errorf("%s", r.errw.String())
	}
	if r.run("status") != 0 || !strings.Contains(r.out.String(), "a newer one") {
		t.Errorf("%s", r.out.String())
	}
	if r.run("make", "-hours", "999") != 1 || !strings.Contains(r.errw.String(), "7 days") {
		t.Errorf("%s", r.errw.String())
	}
	r.pause = func() {
		_ = os.Remove(filepath.Join(r.spool, support.RequestFile))
		r.status(support.Status{State: support.StateNone})
	}
	if r.run("make") != 1 || !strings.Contains(r.errw.String(), "not taken") {
		t.Errorf("%s", r.errw.String())
	}
}

func TestWhatAProgramSaysOfAnErrorIsKept(t *testing.T) {
	programs["test"] = "/bin/sh"
	defer delete(programs, "test")
	var out bytes.Buffer
	if err := runProgram(context.Background(), &out, "test", "-c", "echo printed; echo why >&2; exit 3"); err == nil || !strings.Contains(err.Error(), "exit status 3: why") || out.String() != "printed\n" {
		t.Errorf("%v %q", err, out.String())
	}
	// the journal passes over a damaged file, says so and ends well: that is told, and is no failure
	journal := programs["journalctl"]
	programs["journalctl"] = "/bin/sh"
	defer func() { programs["journalctl"] = journal }()
	var said *collect.Said
	if err := runProgram(context.Background(), &out, "journalctl", "-c", "echo ignoring file >&2"); !errors.As(err, &said) || said.Err != nil || said.Text != "ignoring file" {
		t.Errorf("%v", err)
	}
	if err := runProgram(context.Background(), &out, "journalctl", "-c", "echo Bad message >&2; exit 1"); !errors.As(err, &said) || said.Err == nil || said.Text != "Bad message" {
		t.Errorf("%v", err)
	}
	if err := runProgram(context.Background(), &out, "test", "-c", "echo a word >&2"); err != nil {
		t.Errorf("%v", err)
	}
	if err := runProgram(context.Background(), &out, "rm"); err == nil {
		t.Error("a program that is not in the list ran")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := runProgram(ctx, &out, "test", "-c", "exec sleep 30"); err == nil || time.Since(start) > 10*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}
