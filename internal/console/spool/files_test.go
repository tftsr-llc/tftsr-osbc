// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOnlyAFinishedFileOfTheConsoleIsGiven(t *testing.T) {
	d := Files{Captures: t.TempDir(), Backups: t.TempDir(), Owner: os.Getuid()}
	now := time.Now()
	put := func(dir, name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	good := put(d.Captures, "osbc-capture-sbc-1-20261223-100000.pcap")
	bak := put(d.Backups, "osbc-backup-sbc-1-20261223-100000.osbc")
	old := put(d.Captures, "osbc-capture-old-20261223-100000.pcap")
	if err := os.Chtimes(filepath.Join(d.Captures, old), now.Add(-25*time.Hour), now.Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	link := "osbc-capture-link-20261223-100000.pcap"
	if err := os.Symlink("/etc/passwd", filepath.Join(d.Captures, link)); err != nil {
		t.Fatal(err)
	}
	bad := []string{old, link, put(d.Captures, "osbc-capture-x-20261223-100000.pcap.part"), put(d.Captures, "osbc-backup-x-20261223-100000.osbc"), put(d.Captures, "notes.txt"), "../" + good, "", "osbc-capture-none-20261223-100000.pcap"}
	l, err := d.List(now)
	if err != nil || len(l) != 2 {
		t.Fatalf("%+v %v", l, err)
	}
	for _, n := range []string{good, bak} {
		f, x, err := d.Open(n, now)
		if err != nil || x.Size != 1 || x.Name != n {
			t.Fatal(n, x, err)
		}
		_ = f.Close()
	}
	for _, n := range bad {
		if f, _, err := d.Open(n, now); err == nil {
			_ = f.Close()
			t.Errorf("%q was given", n)
		}
	}
	d.Owner++
	if l, err := d.List(now); err != nil || len(l) != 0 {
		t.Error("the file of somebody else is listed")
	}
	if _, _, err := d.Open(good, now); err == nil {
		t.Error("the file of somebody else is given")
	}
}
