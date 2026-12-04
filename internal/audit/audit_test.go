// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func key() []byte { return bytes.Repeat([]byte{0x42}, 32) }

func open(t *testing.T) (*Log, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "audit")
	l, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, dir
}

func ev(action string) Event {
	return Event{Actor: "alice", Role: "admin", Source: "192.0.2.7", Action: action, Target: "config", Result: ResultOK}
}

func appendN(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := l.Append(ev(fmt.Sprintf("config.edit.%d", i))); err != nil {
			t.Fatal(err)
		}
	}
}

func lines(t *testing.T, dir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, LogFile)) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func writeLines(t *testing.T, dir string, ls []string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, LogFile), []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRecordsAreChainedAndVerify(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 3)
	res, err := Verify(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 3 || res.LastSeq != 3 {
		t.Errorf("result %+v", res)
	}
	var prev string
	for i, ln := range lines(t, dir) {
		var r Record
		if err := json.Unmarshal([]byte(ln), &r); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			// the first record names the log: a random id, so a log cannot be swapped for another one that starts the same way
			if len(r.Prev) != 64 {
				t.Errorf("the first record's prev is %q, want the log id (64 hex characters)", r.Prev)
			}
			prev = r.Prev
		}
		if r.Seq != uint64(i+1) || r.Prev != prev || r.MAC == "" || r.Time.Location().String() != "UTC" {
			t.Errorf("record %d: %+v (prev want %q)", i, r, prev)
		}
		prev = r.MAC
	}
}

func TestReopeningContinuesTheChain(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	_ = l.Close()
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l2.Close() }()
	r, err := l2.Append(ev("login"))
	if err != nil || r.Seq != 3 {
		t.Fatalf("seq %d, %v", r.Seq, err)
	}
	if res, err := Verify(dir, key()); err != nil || res.Records != 3 {
		t.Errorf("%+v %v", res, err)
	}
}

func TestATamperedRecordIsFoundAtItsSequenceNumber(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 4)
	ls := lines(t, dir)
	ls[1] = strings.Replace(ls[1], `"result":"ok"`, `"result":"denied"`, 1)
	writeLines(t, dir, ls)
	_, err := Verify(dir, key())
	if err == nil || !strings.Contains(err.Error(), "record 2") {
		t.Errorf("a changed record was not found at 2: %v", err)
	}
}

func TestADeletedOrReorderedRecordBreaksTheChain(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 4)
	ls := lines(t, dir)
	writeLines(t, dir, []string{ls[0], ls[2], ls[3]})
	if _, err := Verify(dir, key()); err == nil {
		t.Error("a deleted record was not found")
	}
	writeLines(t, dir, []string{ls[0], ls[2], ls[1], ls[3]})
	if _, err := Verify(dir, key()); err == nil {
		t.Error("reordered records were not found")
	}
}

func TestACutShortLogIsFoundThroughTheCheckpoint(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 4)
	ls := lines(t, dir)
	writeLines(t, dir, ls[:2]) // the chain is still valid up to 2
	_, err := Verify(dir, key())
	if err == nil || !strings.Contains(err.Error(), "checkpoint") {
		t.Errorf("a log cut short was not found: %v", err)
	}
}

func TestATamperedCheckpointIsFound(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	p := filepath.Join(dir, CheckpointFile)
	b, _ := os.ReadFile(p) //nolint:gosec // test path
	if err := os.WriteFile(p, bytes.Replace(b, []byte(`"seq":2`), []byte(`"seq":1`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, key()); err == nil {
		t.Error("a changed checkpoint was accepted")
	}
}

func TestAnotherKeyDoesNotVerify(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	if _, err := Verify(dir, bytes.Repeat([]byte{0x01}, 32)); err == nil {
		t.Error("a log verified under another key")
	}
}

func TestAShortKeyIsRefused(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "a"), []byte("short")); err == nil {
		t.Error("a 5-byte key was accepted")
	}
}

func TestACorruptLogIsNotAppendedTo(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 3)
	_ = l.Close()
	ls := lines(t, dir)
	ls[1] = strings.Replace(ls[1], `"actor":"alice"`, `"actor":"mallory"`, 1)
	writeLines(t, dir, ls)
	if l2, err := Open(dir, key()); err == nil {
		_ = l2.Close()
		t.Error("a log that does not verify was opened for appending")
	}
}

func TestFilesAreWritablePrivatelyOnly(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 1)
	for _, f := range []string{LogFile, CheckpointFile} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", fi.Mode().Perm())
	}
	_ = l.Close()
	if err := os.Chmod(filepath.Join(dir, LogFile), 0o644); err != nil { //nolint:gosec // the test makes the log readable by others
		t.Fatal(err)
	}
	if l2, err := Open(dir, key()); err == nil {
		_ = l2.Close()
		t.Error("a log readable by others was opened")
	}
}

func TestSecretsAreMaskedByName(t *testing.T) {
	l, dir := open(t)
	e := ev("user.create")
	e.Detail = map[string]string{"user": "bob", "password": "hunter2", "New-Token": "abc", "api_key": "k", "SecretValue": "s", "role": "viewer"}
	if _, err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, LogFile)) //nolint:gosec // test path
	for _, leak := range []string{"hunter2", `"abc"`, `"k"`, `"s"`} {
		if strings.Contains(string(b), leak) {
			t.Errorf("%s was logged", leak)
		}
	}
	if !strings.Contains(string(b), `"user":"bob"`) || !strings.Contains(string(b), `"role":"viewer"`) {
		t.Errorf("plain details were lost: %s", b)
	}
}

func TestEventsAreValidated(t *testing.T) {
	l, _ := open(t)
	long := strings.Repeat("x", MaxField+1)
	bad := map[string]Event{
		"no action":     {Actor: "a", Result: ResultOK},
		"bad result":    {Actor: "a", Action: "x", Result: "maybe"},
		"no actor":      {Action: "x", Result: ResultOK},
		"long target":   {Actor: "a", Action: "x", Target: long, Result: ResultOK},
		"long detail":   {Actor: "a", Action: "x", Result: ResultOK, Detail: map[string]string{"k": long}},
		"many details":  {Actor: "a", Action: "x", Result: ResultOK, Detail: manyDetails(MaxDetails + 1)},
		"control chars": {Actor: "a\nb", Action: "x", Result: ResultOK},
	}
	for name, e := range bad {
		if _, err := l.Append(e); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func manyDetails(n int) map[string]string {
	m := map[string]string{}
	for i := 0; i < n; i++ {
		m[fmt.Sprintf("k%d", i)] = "v"
	}
	return m
}

func TestConcurrentAppendsKeepOneChain(t *testing.T) {
	l, dir := open(t)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := l.Append(ev(fmt.Sprintf("a%d", i))); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if res, err := Verify(dir, key()); err != nil || res.Records != 50 {
		t.Errorf("%+v %v", res, err)
	}
}

func TestAnEmptyLogVerifies(t *testing.T) {
	_, dir := open(t)
	if res, err := Verify(dir, key()); err != nil || res.Records != 0 {
		t.Errorf("%+v %v", res, err)
	}
}

func TestReadReturnsTheNewestRecordsFirstWithinALimit(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 5)
	rs, err := Read(dir, key(), 3)
	if err != nil || len(rs) != 3 || rs[0].Seq != 5 || rs[2].Seq != 3 {
		t.Errorf("%v %v", rs, err)
	}
}

// ---- the review's findings -----------------------------------------------------------------------

func TestOnlyTheExactBytesWeWroteVerify(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 3)
	good := lines(t, dir)
	variants := map[string]func(string) string{
		"duplicate field, other case": func(s string) string {
			return strings.Replace(s, `"actor":"alice"`, `"actor":"mallory","Actor":"alice"`, 1)
		},
		"duplicate field": func(s string) string {
			return strings.Replace(s, `"actor":"alice"`, `"actor":"mallory","actor":"alice"`, 1)
		},
		"escaped letter":              func(s string) string { return strings.Replace(s, `"alice"`, `"\u0061lice"`, 1) },
		"extra whitespace":            func(s string) string { return strings.Replace(s, `"seq":2,`, `"seq": 2,`, 1) },
		"trailing text after a brace": func(s string) string { return s + ` {"seq":9,"actor":"mallory"} junk` },
		"carriage return":             func(s string) string { return s + "\r" },
		"time with an offset":         func(s string) string { return strings.Replace(s, "Z\"", "+00:00\"", 1) },
	}
	for name, f := range variants {
		ls := append([]string(nil), good...)
		ls[1] = f(ls[1])
		if ls[1] == good[1] {
			t.Fatalf("%s: the variant changed nothing", name)
		}
		writeLines(t, dir, ls)
		if _, err := Verify(dir, key()); err == nil {
			t.Errorf("%s verified", name)
		}
	}
}

func TestALogWithoutItsFinalNewlineIsRefusedNotExtended(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	_ = l.Close()
	b, _ := os.ReadFile(filepath.Join(dir, LogFile))                                                   //nolint:gosec // test path
	if err := os.WriteFile(filepath.Join(dir, LogFile), bytes.TrimRight(b, "\n"), 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	// the checkpoint is at record 2, so a log that now shows only 1 complete record is cut short
	if _, err := Verify(dir, key()); err == nil {
		t.Error("a log whose last record lost its newline verified")
	}
}

func TestACrashLeavesAFragmentThatOpenRepairs(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	_ = l.Close()
	f, err := os.OpenFile(filepath.Join(dir, LogFile), os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":3,"time":"2026-11-29T12:00:00Z","actor":"al`); err != nil { // a write cut short, never checkpointed
		t.Fatal(err)
	}
	_ = f.Close()
	if res, err := Verify(dir, key()); err != nil || res.Records != 2 {
		t.Errorf("a reader sees the complete records: %+v %v", res, err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatalf("a fragment that was never checkpointed must be repaired: %v", err)
	}
	defer func() { _ = l2.Close() }()
	if l2.Repaired == 0 {
		t.Error("the repair is not reported, so it cannot be audited")
	}
	r, err := l2.Append(ev("after.crash")) // the repair itself is record 3
	if err != nil || r.Seq != 4 {
		t.Fatalf("%+v %v", r, err)
	}
	if res, err := Verify(dir, key()); err != nil || res.Records != 4 {
		t.Errorf("%+v %v", res, err)
	}
}

func TestAFailedWriteDoesNotBreakTheChain(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	realWrite, realSync := l.write, l.sync
	l.write = func(b []byte) (int, error) { n, _ := realWrite(b[:len(b)/2]); return n, fmt.Errorf("disk full") }
	if _, err := l.Append(ev("will.fail")); err == nil {
		t.Fatal("a failed write reported success")
	}
	l.write = realWrite
	r, err := l.Append(ev("after"))
	if err != nil || r.Seq != 3 {
		t.Fatalf("the log did not recover from a short write: %+v %v", r, err)
	}
	// a failed fsync: the record may or may not be on disk, so the log refuses to go on
	l.sync = func() error { return fmt.Errorf("EIO") }
	if _, err := l.Append(ev("sync.fails")); err == nil {
		t.Fatal("a failed fsync reported success")
	}
	l.sync = realSync
	if _, err := l.Append(ev("later")); err == nil {
		t.Error("the log went on after a failed fsync, with a record of unknown state")
	}
	_ = l.Close()
	if _, err := Open(dir, key()); err != nil {
		t.Errorf("after a restart the log must open (the record is either there or not): %v", err)
	}
}

func TestVerifyWhileTheServiceWritesGivesNoFalseAlarm(t *testing.T) {
	l, dir := open(t)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				if _, err := l.Append(ev(fmt.Sprintf("a%d", i))); err != nil {
					t.Error(err)
					return
				}
			}
		}
	}()
	for i := 0; i < 200; i++ {
		if _, err := Verify(dir, key()); err != nil {
			close(stop)
			<-done
			t.Fatalf("a false alarm while appending: %v", err)
		}
	}
	close(stop)
	<-done
}

func TestTheCheckpointMayBeBehindByOneRecordNotByMore(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	old, _ := os.ReadFile(filepath.Join(dir, CheckpointFile)) //nolint:gosec // test path
	appendN(t, l, 3)
	_ = l.Close()
	if err := os.WriteFile(filepath.Join(dir, CheckpointFile), old, 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	// an older, valid checkpoint with a longer log: neither a reader nor the service accepts it
	if _, err := Verify(dir, key()); err == nil {
		t.Error("a reader accepted a checkpoint 3 records behind")
	}
	if l2, err := Open(dir, key()); err == nil {
		_ = l2.Close()
		t.Error("the service extended a log whose checkpoint is 3 records behind")
	}
}

func TestACheckpointOneBehindIsAcceptedAndMendedByOpen(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	old, _ := os.ReadFile(filepath.Join(dir, CheckpointFile)) //nolint:gosec // test path
	appendN(t, l, 1)
	_ = l.Close()
	if err := os.WriteFile(filepath.Join(dir, CheckpointFile), old, 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	if _, err := Verify(dir, key()); err != nil {
		t.Errorf("a crash between a record and its checkpoint: %v", err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	_ = l2.Close()
	after, _ := os.ReadFile(filepath.Join(dir, CheckpointFile)) //nolint:gosec // test path
	if bytes.Equal(old, after) {
		t.Error("Open left the checkpoint behind, so the slack is already used up")
	}
}

func TestACrashBeforeTheFirstCheckpointDoesNotLockTheLog(t *testing.T) {
	l, dir := open(t)                                           // Open writes a checkpoint for the empty log
	first, _ := os.ReadFile(filepath.Join(dir, CheckpointFile)) //nolint:gosec // test path
	if len(first) == 0 {
		t.Fatal("no checkpoint for an empty log")
	}
	appendN(t, l, 1)
	_ = l.Close()
	if err := os.WriteFile(filepath.Join(dir, CheckpointFile), first, 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatalf("a crash between the first record and its checkpoint locks the log for good: %v", err)
	}
	defer func() { _ = l2.Close() }()
	if r, err := l2.Append(ev("next")); err != nil || r.Seq != 2 {
		t.Errorf("%+v %v", r, err)
	}
}

func TestALogCutToItsFirstRecordWithoutACheckpointIsFound(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 4)
	_ = l.Close()
	ls := lines(t, dir)
	writeLines(t, dir, ls[:1])
	if err := os.Remove(filepath.Join(dir, CheckpointFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, key()); err == nil {
		t.Error("a log cut to one record with its checkpoint deleted verified")
	}
}

func TestACheckpointOfAnotherLogIsFound(t *testing.T) {
	a, dirA := open(t)
	appendN(t, a, 1)
	_ = a.Close()
	b, dirB := open(t)
	appendN(t, b, 1)
	_ = b.Close()
	chkA, _ := os.ReadFile(filepath.Join(dirA, CheckpointFile))                            //nolint:gosec // test path
	if err := os.WriteFile(filepath.Join(dirB, CheckpointFile), chkA, 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	if _, err := Verify(dirB, key()); err == nil {
		t.Error("the checkpoint of another log was accepted")
	}
}

func TestAFailedCheckpointStopsTheLogAndARestartIsNotAFalseAlarm(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 1)
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // the test takes away the right to make files
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }() //nolint:gosec // restore for the cleanup
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	if _, err := l.Append(ev("checkpoint.fails")); err == nil {
		t.Fatal("a failed checkpoint reported success")
	}
	if _, err := l.Append(ev("more")); err == nil {
		t.Error("the log went on after its checkpoint failed")
	}
	_ = l.Close()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // restore the directory
		t.Fatal(err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatalf("a restart after a failed checkpoint: %v", err)
	}
	_ = l2.Close()
}

func TestAnUpperCaseAnchorStillFindsItsRecord(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	seq, mac := l.Head()
	if _, err := VerifyAnchored(dir, key(), Anchor{Seq: seq, MAC: strings.ToUpper(mac)}); err != nil {
		t.Errorf("an anchor typed in capitals: %v", err)
	}
	if _, err := VerifyAnchored(dir, key(), Anchor{Seq: 0, MAC: mac}); err == nil {
		t.Error("an anchor with sequence number 0 is not a record")
	}
}

func TestALongLineIsRefusedWithoutReadingItAll(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 1)
	_ = l.Close()
	f, err := os.OpenFile(filepath.Join(dir, LogFile), os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("x"), 1<<20)
	for i := 0; i < 3; i++ { // 3 MiB with no newline
		if _, err := f.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()
	// a long unfinished last line is a fragment to a reader and is cut off by the service; a long finished line is refused
	if err := os.WriteFile(filepath.Join(dir, LogFile), append(bytes.Repeat([]byte("x"), maxLine+10), '\n'), 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	if _, err := Verify(dir, key()); err == nil {
		t.Error("a line longer than any record verified")
	}
}

func TestMaskingGoesByWholeWordsInTheName(t *testing.T) {
	l, dir := open(t)
	e := ev("x")
	e.Detail = map[string]string{"ping_interval": "30", "bypass": "no", "keyword": "kw", "spinning": "yes", "author": "me", "hashed": "h",
		"apiKey": "k1", "secret-key": "k2", "new_password": "k3", "Pass": "k4", "x_psk": "k5", "snmp_community": "k6", "sdes_inline": "k7", "private_key": "k8"}
	if _, err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, LogFile)) //nolint:gosec // test path
	for _, kept := range []string{`"ping_interval":"30"`, `"bypass":"no"`, `"keyword":"kw"`, `"spinning":"yes"`, `"author":"me"`, `"hashed":"h"`} {
		if !strings.Contains(string(b), kept) {
			t.Errorf("%s was masked: it is not a secret's name", kept)
		}
	}
	for _, leak := range []string{`"k1"`, `"k2"`, `"k3"`, `"k4"`, `"k5"`, `"k6"`, `"k7"`, `"k8"`} {
		if strings.Contains(string(b), leak) {
			t.Errorf("%s was logged", leak)
		}
	}
}

func TestARepairIsRecordedAsAnEvent(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 1)
	_ = l.Close()
	f, _ := os.OpenFile(filepath.Join(dir, LogFile), os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // test path
	_, _ = f.WriteString(`{"seq":2,"ti`)
	_ = f.Close()
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l2.Close() }()
	rs, err := Read(dir, key(), 5)
	if err != nil || len(rs) != 2 || rs[0].Action != "audit.repair" || rs[0].Detail["bytes"] == "" {
		t.Errorf("the repair is not in the log: %v %v", rs, err)
	}
}

func TestLeftoverCheckpointTempFilesAreRemoved(t *testing.T) {
	l, dir := open(t)
	_ = l.Close()
	stray := filepath.Join(dir, ".chk-12345")
	if err := os.WriteFile(stray, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	_ = l2.Close()
	if _, err := os.Stat(stray); err == nil {
		t.Error("a leftover temporary file stayed")
	}
}
func TestAnAnchorKeptElsewhereFindsARolledBackLog(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 2)
	oldLog, _ := os.ReadFile(filepath.Join(dir, LogFile))        //nolint:gosec // test path
	oldChk, _ := os.ReadFile(filepath.Join(dir, CheckpointFile)) //nolint:gosec // test path
	appendN(t, l, 3)
	seq, mac := l.Head()
	if seq != 5 {
		t.Fatalf("head %d", seq)
	}
	_ = l.Close()
	if err := os.WriteFile(filepath.Join(dir, LogFile), oldLog, 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, CheckpointFile), oldChk, 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	if _, err := Verify(dir, key()); err != nil {
		t.Fatalf("both files from one moment are a consistent log: %v", err)
	}
	if _, err := VerifyAnchored(dir, key(), Anchor{Seq: seq, MAC: mac}); err == nil {
		t.Error("a log rolled back past an anchor that was kept elsewhere verified")
	}
}

func TestAnAnchorThatIsInTheLogVerifies(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 3)
	seq, mac := l.Head()
	appendN(t, l, 2)
	if _, err := VerifyAnchored(dir, key(), Anchor{Seq: seq, MAC: mac}); err != nil {
		t.Error(err)
	}
	if _, err := VerifyAnchored(dir, key(), Anchor{Seq: seq, MAC: strings.Repeat("0", 64)}); err == nil {
		t.Error("an anchor with another MAC verified")
	}
}

func TestCharactersThatCanForgeLinesOrTheDisplayAreRefused(t *testing.T) {
	l, _ := open(t)
	for _, bad := range []string{"a\u0085b", "a\u009bb", "a\u2028b", "a\u2029b", "a\u202eb", "a\u200fb", "a\u2066b", "a\ufffdb", "a\xffb", "a\u00adb"} {
		e := ev("x")
		e.Actor = bad
		if _, err := l.Append(e); err == nil {
			t.Errorf("%q was accepted as an actor", bad)
		}
		e = ev("x")
		e.Detail = map[string]string{"k": bad}
		if _, err := l.Append(e); err == nil {
			t.Errorf("%q was accepted as a detail", bad)
		}
	}
	e := ev("x")
	e.Actor = "zoë-用户"
	if _, err := l.Append(e); err != nil {
		t.Errorf("a plain non-ASCII name: %v", err)
	}
}

func TestMoreSecretNamesAndValuesAreMasked(t *testing.T) {
	l, dir := open(t)
	e := ev("sip.trunk.edit")
	e.Detail = map[string]string{"pwd": "p1", "Authorization": "Basic abc", "cookie": "c1", "session": "s1", "ha1": "h1", "otp": "123456",
		"pin": "9999", "bearer": "b1", "note": "set password=hunter2 now", "line": "Authorization: Bearer xyz", "ok": "fine"}
	if _, err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, LogFile)) //nolint:gosec // test path
	for _, leak := range []string{`"p1"`, "Basic abc", `"c1"`, `"s1"`, `"h1"`, "123456", "9999", `"b1"`, "hunter2", "xyz"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("%s was logged:\n%s", leak, b)
		}
	}
	if !strings.Contains(string(b), `"ok":"fine"`) {
		t.Errorf("a plain detail was masked: %s", b)
	}
}

func TestAnUnknownLoginNameIsNeverLoggedAsTypedNorAsAGuessableHash(t *testing.T) {
	l, _ := open(t)
	a, b := l.Unknown("hunter2-typed-as-a-name"), l.Unknown("someone")
	if strings.Contains(a, "hunter2") || !strings.HasPrefix(a, "unknown:") || a == b || len(a) > 40 {
		t.Errorf("%q %q", a, b)
	}
	if l.Unknown("someone") != b {
		t.Error("the same name does not give the same stand-in, so repeated attempts cannot be correlated")
	}
	// keyed: whoever can read the audit records cannot test password guesses against the stand-in
	other, err := Open(filepath.Join(t.TempDir(), "other"), bytes.Repeat([]byte{0x99}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if other.Unknown("someone") == b {
		t.Error("two logs with different keys give the same stand-in: it is an unkeyed hash")
	}
	sum := sha256.Sum256([]byte("osbc-audit-unknown|someone"))
	if strings.Contains(b, hex.EncodeToString(sum[:6])) {
		t.Error("the stand-in is the plain SHA-256 of the name")
	}
}

func TestALogThatIsALinkIsRefused(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 1)
	_ = l.Close()
	p := filepath.Join(dir, LogFile)
	moved := filepath.Join(dir, "real.log")
	if err := os.Rename(p, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, p); err != nil {
		t.Fatal(err)
	}
	if l2, err := Open(dir, key()); err == nil {
		_ = l2.Close()
		t.Error("a log that is a symlink was opened")
	}
	if _, err := Verify(dir, key()); err == nil {
		t.Error("a log that is a symlink was verified")
	}
}

func TestReadyTellsWhetherTheLogCanTakeARecord(t *testing.T) {
	l, _ := open(t)
	if err := l.Ready(); err != nil {
		t.Fatal(err)
	}
	l.sync = func() error { return fmt.Errorf("EIO") }
	_, _ = l.Append(ev("x"))
	if err := l.Ready(); err == nil {
		t.Error("a log that stopped after a failed fsync says it is ready")
	}
	_ = l.Close()
	l2, _ := open(t)
	_ = l2.Close()
	if err := l2.Ready(); err == nil {
		t.Error("a closed log says it is ready")
	}
}

func TestCheckSaysWhetherAnEventWouldBeAccepted(t *testing.T) {
	if err := Check(ev("x")); err != nil {
		t.Errorf("a good event: %v", err)
	}
	bad := ev("x")
	bad.Actor = "host:bob\nroot"
	if err := Check(bad); err == nil {
		t.Error("an actor with a newline would be accepted")
	}
	if err := Check(Event{}); err == nil {
		t.Error("an empty event would be accepted")
	}
}

func TestSafeTextCutsAtACharacterAndKeepsItPrintable(t *testing.T) {
	long := strings.Repeat("é", 200)
	got := SafeText(long, 101)
	if len(got) > 101 || !strings.HasPrefix(long, got) || strings.ContainsRune(got, '�') {
		t.Errorf("%d bytes %q", len(got), got)
	}
	if got := SafeText("a\x00b\nc\u202ed", 50); got != "a b c d" {
		t.Errorf("%q", got)
	}
}

func TestWalkVisitsEveryRecordInOrderAndRefusesALogThatDoesNotVerify(t *testing.T) {
	dir := t.TempDir() + "/audit"
	key := bytes.Repeat([]byte{9}, 32)
	l, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	for i := 0; i < 5; i++ {
		if _, err := l.Append(Event{Actor: "a", Action: "x", Target: strconv.Itoa(i), Result: ResultOK}); err != nil {
			t.Fatal(err)
		}
	}
	var seen []string
	if pruned, err := Walk(dir, key, func(r Record) { seen = append(seen, r.Target) }); err != nil || pruned || strings.Join(seen, "") != "01234" {
		t.Fatalf("%v %v %v", seen, pruned, err)
	}
	if _, err := Walk(dir, []byte("wrong key wrong key wrong key wrong"), func(Record) {}); err == nil {
		t.Error("a log checked with the wrong key was read")
	}
}
