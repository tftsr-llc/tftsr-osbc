// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

func TestARefusedRecordOfTheConsoleIsNeverSilent(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	var log strings.Builder
	var got []audit.Event
	c := &consoleTrouble{now: func() time.Time { return now }}
	round := func() {
		c.collect(dir, os.Getuid(), func(e audit.Event) error { got = append(got, e); return nil }, &log)
	}
	round()
	if len(c.lines()) != 0 || log.Len() != 0 || len(got) != 0 {
		t.Fatal("trouble without a reason:", c.lines(), log.String(), got)
	}
	for i := range 30 {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)+"\n.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	round()
	if n := strings.Count(log.String(), "\n"); n < 2 || n > maxRefusedLines+1 {
		t.Errorf("%d lines in the journal", n)
	}
	if len(got) != 1 || got[0].Action != "audit.console.refused" || got[0].Result != audit.ResultDenied || got[0].Detail["files"] != "30" {
		t.Errorf("the audit log: %+v", got)
	}
	// the same again in the next round is said again
	if err := os.WriteFile(filepath.Join(dir, "x.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	log.Reset()
	round()
	if !strings.Contains(log.String(), "x.json") || len(got) != 2 {
		t.Error(log.String(), len(got))
	}
	// one alarm, with a count
	if l := c.lines(); len(l) != 1 || !strings.Contains(l[0], "31 ") {
		t.Errorf("%q", l)
	}
	now = now.Add(refusedStays - time.Minute)
	if round(); len(c.lines()) != 1 {
		t.Error("the alarm ended too early")
	}
	now = now.Add(2 * time.Minute)
	if round(); len(c.lines()) != 0 {
		t.Errorf("it does not end: %q", c.lines())
	}
}

func TestARecordOfTheConsoleThatCannotBeReadIsAnAlarm(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every file")
	}
	dir := t.TempDir()
	ev := audit.Event{Actor: "vera", Source: "console", Action: "console.login", Result: audit.ResultOK, Detail: map[string]string{}}
	if err := spool.Write(dir, time.Now(), ev); err != nil {
		t.Fatal(err)
	}
	f, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if err := os.Chmod(f[0], 0); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	n := 0
	var full error
	now := time.Unix(1700000000, 0)
	c := &consoleTrouble{now: func() time.Time { return now }}
	round := func() {
		c.collect(dir, os.Getuid(), func(audit.Event) error {
			if full == nil {
				n++
			}
			return full
		}, &log)
	}
	round()
	if len(c.lines()) != 0 {
		t.Error("an alarm for a record that has only just come")
	}
	// a file that is refused meanwhile is said too
	if err := os.WriteFile(filepath.Join(dir, "x.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	full = errors.New("no")
	if round(); !strings.Contains(log.String(), "x.json") || strings.Count(log.String(), "records of the console wait") != 1 || len(c.lines()) != 1 {
		t.Errorf("%q %q", log.String(), c.lines())
	}
	full = nil
	log.Reset()
	c.refused = 0
	now = now.Add(waitsLong)
	round()
	if len(c.lines()) != 1 || n != 0 || log.Len() != 0 {
		t.Errorf("%q %d %q", c.lines(), n, log.String())
	}
	if err := os.Chmod(f[0], 0o640); err != nil { //nolint:gosec // the mode of a record
		t.Fatal(err)
	}
	full = errors.New("the disk is full")
	round()
	now = now.Add(waitsLong)
	if round(); len(c.lines()) != 1 || !strings.Contains(c.lines()[0], "disk is full") {
		t.Errorf("%q", c.lines())
	}
	full = nil
	if round(); len(c.lines()) != 0 || n != 1 {
		t.Errorf("%q %d", c.lines(), n)
	}
}

func TestTheRecordsOfTheConsoleAreTakenUntilTheServiceEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &consoleTrouble{now: time.Now}
	c.run(ctx, t.TempDir(), os.Getuid(), time.Hour, func(audit.Event) error { return nil }, &strings.Builder{})
}
