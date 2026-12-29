// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// personFake says which way an apply came in.
type personFake struct{ how []string }

func (f *personFake) Apply(config.Config) error { f.how = append(f.how, "apply"); return nil }
func (f *personFake) ApplyCutting(config.Config) error {
	f.how = append(f.how, "cutting")
	return nil
}

func (f *personFake) ApplyLeftOver(_ config.Config, cut bool) error {
	f.how = append(f.how, map[bool]string{false: "left over", true: "left over, cutting"}[cut])
	return nil
}

// A person's commit or rollback reaches the applier as one through the helper as it runs: what restarts the services that were left on other files is not dropped on
// the way, and neither is the phrase for a ringing 911 call.
func TestAPersonsChangeReachesTheApplierThroughTheHelper(t *testing.T) {
	dir := spool(t)
	f := &personFake{}
	c := &applyspool.Client{Dir: dir, Timeout: patience, Poll: 5 * time.Millisecond}
	for _, ask := range []func() error{
		func() error { return c.Apply(cfg()) },
		func() error { return c.ApplyCutting(cfg()) },
		func() error { return c.ApplyLeftOver(cfg(), false) },
		func() error { return c.ApplyLeftOver(cfg(), true) },
	} {
		done := make(chan error, 1)
		go func() { done <- ask() }()
		for deadline := time.Now().Add(patience); ; time.Sleep(10 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(dir, applyspool.RequestFile)); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no request")
			}
		}
		var out, errs bytes.Buffer
		args := []string{"run", "-spool", dir, "-owner", me(t), "-state-dir", t.TempDir(), "-min-interval", "0"}
		if code := run(args, &out, &errs, func(string, string, io.Writer) applyspool.Applier { return f }); code != 0 {
			t.Fatal(code, errs.String())
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"apply", "cutting", "left over", "left over, cutting"}; !slices.Equal(f.how, want) {
		t.Errorf("%q", f.how)
	}
}

// It has the limit on how often like any apply, and with an applier that cannot do it, it is the apply that was asked for otherwise.
func TestAPersonsChangeIsLimitedLikeAnyApply(t *testing.T) {
	f := &personFake{}
	l := &limiter{inner: f, file: filepath.Join(t.TempDir(), "last"), min: time.Hour, now: time.Now}
	if err := l.ApplyLeftOver(cfg(), false); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyLeftOver(cfg(), false); err == nil || len(f.how) != 1 {
		t.Errorf("%v %q", err, f.how)
	}
	plain := &fake{}
	l = &limiter{inner: plain, file: filepath.Join(t.TempDir(), "last"), now: time.Now}
	if err := l.ApplyLeftOver(cfg(), true); err != nil || len(plain.got) != 1 {
		t.Errorf("%v %d", err, len(plain.got))
	}
}
