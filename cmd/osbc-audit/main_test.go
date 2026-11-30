// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
)

func runCmd(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// fixture makes a key and a log of n records.
func fixture(t *testing.T, n int) (dir, keyFile string) {
	t.Helper()
	base := t.TempDir()
	keyFile = filepath.Join(base, "audit.key")
	if code, _, errs := runCmd("keygen", "-key-file", keyFile); code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	key, err := audit.LoadKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(base, "audit")
	l, err := audit.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := l.Append(audit.Event{Actor: "alice", Action: "login", Result: audit.ResultOK}); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	return dir, keyFile
}

func TestVerifyReportsAGoodLog(t *testing.T) {
	dir, key := fixture(t, 3)
	code, out, errs := runCmd("verify", "-dir", dir, "-key-file", key)
	if code != 0 || !strings.Contains(out, "3 records") || !strings.Contains(out, "last 3") {
		t.Errorf("exit %d, out %q, err %q", code, out, errs)
	}
}

func TestVerifyNamesTheRecordThatIsWrong(t *testing.T) {
	dir, key := fixture(t, 3)
	p := filepath.Join(dir, audit.LogFile)
	b, _ := os.ReadFile(p) //nolint:gosec // test path
	if err := os.WriteFile(p, bytes.Replace(b, []byte(`"actor":"alice"`), []byte(`"actor":"mallory"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runCmd("verify", "-dir", dir, "-key-file", key)
	if code != 1 || !strings.Contains(errs, "record 1") {
		t.Errorf("exit %d, err %q", code, errs)
	}
}

func TestTailPrintsTheNewestRecordsFirst(t *testing.T) {
	dir, key := fixture(t, 5)
	code, out, errs := runCmd("tail", "-dir", dir, "-key-file", key, "-n", "2")
	ls := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(ls) != 2 || !strings.Contains(ls[0], `"seq":5`) || !strings.Contains(ls[1], `"seq":4`) {
		t.Errorf("exit %d, out %q, err %q", code, out, errs)
	}
}

func TestKeygenWritesAPrivateKeyAndNeverReplacesOne(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	if code, _, errs := runCmd("keygen", "-key-file", p); code != 0 {
		t.Fatal(errs)
	}
	if code, _, _ := runCmd("keygen", "-key-file", p); code != 1 {
		t.Error("a second keygen replaced the key")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"nope"}, {"verify", "extra"}, {"tail", "-n", "0"}, {"tail", "-n", "100000"}, {"verify", "-bogus"}} {
		if code, _, _ := runCmd(args...); code != 2 && code != 1 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code, _, _ := runCmd(); code != 2 {
		t.Errorf("no command: exit %d, want 2", code)
	}
	if code, _, _ := runCmd("nope"); code != 2 {
		t.Errorf("unknown command: exit %d, want 2", code)
	}
}

func TestHeadAndAnAnchorFindARolledBackLog(t *testing.T) {
	dir, key := fixture(t, 3)
	code, out, errs := runCmd("head", "-dir", dir, "-key-file", key)
	f := strings.Fields(out)
	if code != 0 || len(f) != 2 || f[0] != "3" || len(f[1]) != 64 {
		t.Fatalf("head: exit %d, out %q, err %q", code, out, errs)
	}
	anchor := f[0] + ":" + f[1]
	if code, out, errs := runCmd("verify", "-dir", dir, "-key-file", key, "-anchor", anchor); code != 0 || !strings.Contains(out, "anchor") {
		t.Errorf("a good anchor: exit %d, out %q, err %q", code, out, errs)
	}
	if code, _, _ := runCmd("verify", "-dir", dir, "-key-file", key, "-anchor", "4:"+f[1]); code != 1 {
		t.Error("an anchor beyond the log verified")
	}
	if code, _, _ := runCmd("verify", "-dir", dir, "-key-file", key, "-anchor", "3:"+strings.Repeat("0", 64)); code != 1 {
		t.Error("an anchor with another MAC verified")
	}
	for _, bad := range []string{"x", "3", "3:zz", ":", "0:" + f[1], "3:" + f[1][:10]} {
		if code, _, _ := runCmd("verify", "-dir", dir, "-key-file", key, "-anchor", bad); code != 2 {
			t.Errorf("anchor %q: exit %d, want 2", bad, code)
		}
	}
}

// rotated makes a log of n records in segments of the smallest size.
func rotated(t *testing.T, n int) (dir, keyFile string) {
	t.Helper()
	base := t.TempDir()
	keyFile = filepath.Join(base, "audit.key")
	if code, _, errs := runCmd("keygen", "-key-file", keyFile); code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	key, err := audit.LoadKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(base, "audit")
	l, err := audit.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetSegmentLimit(audit.MinSegmentBytes); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := l.Append(audit.Event{Actor: "alice", Action: "config.commit", Result: audit.ResultOK}); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	return dir, keyFile
}

func TestSegmentsListsTheRotatedFiles(t *testing.T) {
	dir, keyFile := rotated(t, 40)
	code, out, errs := runCmd("segments", "-dir", dir, "-key-file", keyFile)
	if code != 0 || strings.Count(out, "audit-0000") < 2 || !strings.Contains(out, "first=1 ") {
		t.Errorf("%d %q %q", code, out, errs)
	}
	if code, out, _ := runCmd("segments", "-dir", filepath.Join(t.TempDir(), "none"), "-key-file", keyFile); code == 0 {
		t.Errorf("a directory without a log: %q", out)
	}
}

func TestPruneNeedsTheConfirmationAndKeepsTheLogVerifiable(t *testing.T) {
	dir, keyFile := rotated(t, 60)
	if code, _, errs := runCmd("prune", "-dir", dir, "-key-file", keyFile, "-keep", "1"); code != 2 || !strings.Contains(errs, "-yes") {
		t.Errorf("without -yes: %d %q", code, errs)
	}
	if code, _, _ := runCmd("prune", "-dir", dir, "-key-file", keyFile, "-yes"); code != 2 {
		t.Errorf("without -keep: %d", code)
	}
	code, out, errs := runCmd("prune", "-dir", dir, "-key-file", keyFile, "-keep", "1", "-yes")
	if code != 0 || !strings.Contains(out, "removed") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if code, out, errs := runCmd("verify", "-dir", dir, "-key-file", keyFile); code != 0 || !strings.Contains(out, "last 60") {
		t.Errorf("after the prune: %d %q %q", code, out, errs)
	}
	if code, out, _ := runCmd("prune", "-dir", dir, "-key-file", keyFile, "-keep", "1", "-yes"); code != 0 || !strings.Contains(out, "removed 0") {
		t.Errorf("nothing left to prune: %d %q", code, out)
	}
}

// position writes a forwarding position sealed with the key, as the service does.
func position(t *testing.T, path, keyFile string, seq uint64, mac string) {
	t.Helper()
	key, err := audit.LoadKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	chk := audit.SignWith(key, "forward-position", strconv.FormatUint(seq, 10), mac)
	b := fmt.Sprintf(`{"acked_seq":%d,"acked_mac":%q,"chk":%q}`+"\n", seq, mac, chk)
	if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPruneDoesNotRemoveRecordsThatWereNeverForwarded(t *testing.T) {
	dir, keyFile := rotated(t, 80)
	segs, _ := audit.Segments(dir)
	if len(segs) < 4 {
		t.Fatalf("%d segments", len(segs))
	}
	state := filepath.Join(filepath.Dir(dir), "forward.state")               // where the service keeps it, next to the audit directory
	position(t, state, keyFile, segs[2].FirstSeq-1, strings.Repeat("a", 64)) // the first two segments were forwarded
	code, out, errs := runCmd("prune", "-dir", dir, "-key-file", keyFile, "-keep", "0", "-yes")
	if code != 0 || !strings.Contains(out, "removed 2 segments") || !strings.Contains(out, "not forwarded") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	left, _ := audit.Segments(dir)
	if len(left) != len(segs)-2 || left[0].FirstSeq != segs[2].FirstSeq {
		t.Errorf("%+v", left)
	}
	// with -force-unforwarded the operator takes the loss
	if code, out, _ := runCmd("prune", "-dir", dir, "-key-file", keyFile, "-keep", "0", "-yes", "-force-unforwarded"); code != 0 || !strings.Contains(out, "removed") {
		t.Errorf("%d %q", code, out)
	}
	if left, _ := audit.Segments(dir); len(left) != 0 {
		t.Errorf("%+v", left)
	}
}

func TestPruneWithAStateThatWasChangedOrNeverForwardedRefusesToGuess(t *testing.T) {
	dir, keyFile := rotated(t, 60)
	state := filepath.Join(filepath.Dir(dir), "forward.state")
	if err := os.WriteFile(state, []byte(`{"acked_seq":50,"acked_mac":"`+strings.Repeat("a", 64)+`","chk":"`+strings.Repeat("0", 64)+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCmd("prune", "-dir", dir, "-key-file", keyFile, "-keep", "0", "-yes"); code != 1 || !strings.Contains(errs, "seal") {
		t.Errorf("a position that does not verify: %d %q", code, errs)
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := runCmd("prune", "-dir", dir, "-key-file", keyFile, "-keep", "0", "-yes"); code != 0 || !strings.Contains(out, "removed") {
		t.Errorf("no forwarding configured: %d %q %q", code, out, errs)
	}
}
