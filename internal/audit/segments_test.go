// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// smallLog is a log that rotates after a few records.
func smallLog(t *testing.T, n int) (*Log, string) {
	t.Helper()
	l, dir := open(t)
	if err := l.SetSegmentLimit(MinSegmentBytes); err != nil {
		t.Fatal(err)
	}
	appendN(t, l, n)
	return l, dir
}

func segmentFiles(t *testing.T, dir string) []Segment {
	t.Helper()
	s, err := Segments(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTheLogRotatesAtTheLimitAndTheChainContinuesAcrossSegments(t *testing.T) {
	l, dir := smallLog(t, 40)
	segs := segmentFiles(t, dir)
	if len(segs) < 3 {
		t.Fatalf("40 records of ~300 bytes with a %d byte limit made %d segments", MinSegmentBytes, len(segs))
	}
	for i, s := range segs {
		if s.Name != segmentName(s.FirstSeq) || (i > 0 && s.FirstSeq <= segs[i-1].FirstSeq) || s.Size < MinSegmentBytes {
			t.Errorf("segment %d: %+v", i, s)
		}
	}
	res, err := Verify(dir, key())
	if err != nil || res.Records != 40 || res.LastSeq != 40 {
		t.Fatalf("%+v %v", res, err)
	}
	rs, err := Read(dir, key(), 5)
	if err != nil || len(rs) != 5 || rs[0].Seq != 40 || rs[4].Seq != 36 {
		t.Errorf("%v %v", rs, err)
	}
	_ = l.Close()
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatalf("reopening a rotated log: %v", err)
	}
	defer func() { _ = l2.Close() }()
	if r, err := l2.Append(ev("after.reopen")); err != nil || r.Seq != 41 {
		t.Errorf("%+v %v", r, err)
	}
	if res, err := Verify(dir, key()); err != nil || res.Records != 41 {
		t.Errorf("%+v %v", res, err)
	}
	for _, f := range []string{LogFile, CheckpointFile} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
	for _, s := range segmentFiles(t, dir) {
		if fi, err := os.Stat(filepath.Join(dir, s.Name)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", s.Name, fi, err)
		}
	}
}

func TestTheSegmentLimitHasABoundAndALargeDefault(t *testing.T) {
	l, _ := open(t)
	if err := l.SetSegmentLimit(MinSegmentBytes - 1); err == nil {
		t.Error("a limit below the minimum was accepted")
	}
	if err := l.SetSegmentLimit(0); err == nil {
		t.Error("rotation cannot be switched off: the log would grow without a bound in one file")
	}
	if DefaultSegmentBytes < 1<<20 {
		t.Errorf("default %d", DefaultSegmentBytes)
	}
}

func TestASegmentThatWasChangedRemovedOrMovedIsFound(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string, segs []Segment){
		"a changed record": func(t *testing.T, dir string, segs []Segment) {
			p := filepath.Join(dir, segs[0].Name)
			b, _ := os.ReadFile(p) //nolint:gosec // test path
			b = []byte(strings.Replace(string(b), "config.edit.1", "config.edit.X", 1))
			if err := os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // test path
				t.Fatal(err)
			}
		},
		"a missing middle segment": func(t *testing.T, dir string, segs []Segment) {
			if err := os.Remove(filepath.Join(dir, segs[1].Name)); err != nil {
				t.Fatal(err)
			}
		},
		"the oldest segment removed without a base": func(t *testing.T, dir string, segs []Segment) {
			if err := os.Remove(filepath.Join(dir, segs[0].Name)); err != nil {
				t.Fatal(err)
			}
		},
		"a segment under another name": func(t *testing.T, dir string, segs []Segment) {
			if err := os.Rename(filepath.Join(dir, segs[1].Name), filepath.Join(dir, segmentName(segs[1].FirstSeq+1))); err != nil {
				t.Fatal(err)
			}
		},
		"two segments swapped": func(t *testing.T, dir string, segs []Segment) {
			a, b := filepath.Join(dir, segs[0].Name), filepath.Join(dir, segs[1].Name)
			tmp := filepath.Join(dir, "swap")
			for _, mv := range [][2]string{{a, tmp}, {b, a}, {tmp, b}} {
				if err := os.Rename(mv[0], mv[1]); err != nil {
					t.Fatal(err)
				}
			}
		},
		"an empty segment": func(t *testing.T, dir string, segs []Segment) {
			if err := os.WriteFile(filepath.Join(dir, segs[0].Name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a segment that ends in half a record": func(t *testing.T, dir string, segs []Segment) {
			f, err := os.OpenFile(filepath.Join(dir, segs[0].Name), os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // test path
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if _, err := f.WriteString(`{"seq":`); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, damage := range cases {
		l, dir := smallLog(t, 30)
		_ = l.Close()
		segs := segmentFiles(t, dir)
		damage(t, dir, segs)
		if _, err := Verify(dir, key()); err == nil {
			t.Errorf("%s: the log still verifies", name)
		}
		if l2, err := Open(dir, key()); err == nil {
			_ = l2.Close()
			t.Errorf("%s: a damaged log was opened for appending", name)
		}
	}
}

func TestSegmentFilesThatAreNotOursAreIgnoredOrRefused(t *testing.T) {
	l, dir := smallLog(t, 30)
	_ = l.Close()
	for _, name := range []string{"audit-1.log", "audit-notanumber.log", "audit-00000000000000000001.log.bak", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Verify(dir, key()); err != nil {
		t.Errorf("files that are not segments must not matter: %v", err)
	}
	segs := segmentFiles(t, dir)
	link := filepath.Join(dir, segmentName(9999))
	if err := os.Symlink(filepath.Join(dir, segs[0].Name), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, key()); err == nil {
		t.Error("a segment that is a link was accepted")
	}
}

func TestACrashInTheMiddleOfARotationIsRepairedAtOpen(t *testing.T) {
	// the segment was linked, the new file was not put in place: two names for one file
	l, dir := open(t)
	appendN(t, l, 5)
	_ = l.Close()
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	first := l2.activeFirst
	_ = l2.Close()
	if err := os.Link(filepath.Join(dir, LogFile), filepath.Join(dir, segmentName(first))); err != nil {
		t.Fatal(err)
	}
	if res, err := Verify(dir, key()); err != nil || res.Records != 5 {
		t.Fatalf("a reader meeting the half-rotated state: %+v %v", res, err)
	}
	l3, err := Open(dir, key())
	if err != nil {
		t.Fatalf("a rotation that did not finish must not stop the service: %v", err)
	}
	defer func() { _ = l3.Close() }()
	if len(segmentFiles(t, dir)) != 0 {
		t.Error("the half-made segment was not removed")
	}
	if r, err := l3.Append(ev("go.on")); err != nil || r.Seq != 6 {
		t.Errorf("%+v %v", r, err)
	}
	// a rotation that finished but left a stray temporary file
	if err := os.WriteFile(filepath.Join(dir, ".next-123"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = l3.Close()
	l4, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	_ = l4.Close()
	if _, err := os.Stat(filepath.Join(dir, ".next-123")); err == nil {
		t.Error("a stray temporary file of a rotation was kept")
	}
}

// rotateForTest rotates the log now, whatever the size of the active file.
func (l *Log) rotateForTest() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rotateLocked()
}

func TestAnEmptyActiveFileAfterARotationCarriesTheChain(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 7)
	if err := l.rotateForTest(); err != nil { // the segment holds records 1..7, the active file starts empty
		t.Fatal(err)
	}
	if got := segmentFiles(t, dir); len(got) != 1 || got[0].FirstSeq != 1 {
		t.Fatalf("%+v", got)
	}
	if res, err := Verify(dir, key()); err != nil || res.Records != 7 || res.LastSeq != 7 {
		t.Fatalf("a log whose active file is empty: %+v %v", res, err)
	}
	_ = l.Close()
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatalf("an empty active file after a rotation: %v", err)
	}
	defer func() { _ = l2.Close() }()
	if seq, _ := l2.Head(); seq != 7 {
		t.Errorf("head %d", seq)
	}
	r, err := l2.Append(ev("first.in.new.file"))
	if err != nil || r.Seq != 8 {
		t.Fatalf("%+v %v", r, err)
	}
	if res, err := Verify(dir, key()); err != nil || res.LastSeq != 8 || res.Records != 8 {
		t.Errorf("%+v %v", res, err)
	}
	if rs, err := Read(dir, key(), 3); err != nil || len(rs) != 3 || rs[0].Seq != 8 || rs[2].Seq != 6 {
		t.Errorf("%v %v", rs, err)
	}
}

func TestARotationThatFailsDoesNotLoseTheRecord(t *testing.T) {
	l, dir := open(t)
	if err := l.SetSegmentLimit(MinSegmentBytes); err != nil {
		t.Fatal(err)
	}
	appendN(t, l, 3)
	// a file already has the name the next segment would get, so the rotation cannot be done
	if err := os.WriteFile(filepath.Join(dir, segmentName(1)), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if _, err := l.Append(ev("keeps.going")); err != nil {
			t.Fatalf("a rotation that failed must not fail an event: %v", err)
		}
	}
	if l.RotateError() == nil {
		t.Error("the failure is not visible")
	}
	if err := os.Remove(filepath.Join(dir, segmentName(1))); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(ev("rotates.now")); err != nil {
		t.Fatal(err)
	}
	if l.RotateError() != nil || len(segmentFiles(t, dir)) != 1 {
		t.Errorf("%v %v", l.RotateError(), segmentFiles(t, dir))
	}
	if res, err := Verify(dir, key()); err != nil || res.Records != 24 {
		t.Errorf("%+v %v", res, err)
	}
}

func TestVerifyWhileTheServiceRotatesGivesNoFalseAlarm(t *testing.T) {
	l, dir := open(t)
	if err := l.SetSegmentLimit(MinSegmentBytes); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 400; i++ {
			if _, err := l.Append(ev("busy")); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for {
		select {
		case <-done:
			if res, err := Verify(dir, key()); err != nil || res.Records != 400 {
				t.Errorf("%+v %v", res, err)
			}
			return
		default:
			if _, err := Verify(dir, key()); err != nil {
				t.Fatalf("a false alarm while the service rotates: %v", err)
			}
		}
	}
}

func TestPruneRemovesTheOldestSegmentsAndTheChainStillVerifies(t *testing.T) {
	l, dir := smallLog(t, 60)
	_ = l.Close()
	before := segmentFiles(t, dir)
	removed, err := Prune(dir, key(), 2)
	if err != nil {
		t.Fatal(err)
	}
	after := segmentFiles(t, dir)
	if removed != len(before)-2 || len(after) != 2 {
		t.Fatalf("removed %d of %d, %d left", removed, len(before), len(after))
	}
	res, err := Verify(dir, key())
	if err != nil || res.LastSeq != 60 || res.Records >= 60 || res.Records == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatalf("a pruned log must open: %v", err)
	}
	if r, err := l2.Append(ev("after.prune")); err != nil || r.Seq != 61 {
		t.Errorf("%+v %v", r, err)
	}
	_ = l2.Close()
	if _, err := Verify(dir, key()); err != nil {
		t.Error(err)
	}
	// pruning again with nothing to prune does nothing
	if n, err := Prune(dir, key(), 2); err != nil || n != 0 {
		t.Errorf("%d %v", n, err)
	}
	if n, err := Prune(dir, key(), 0); err != nil || n != 2 {
		t.Errorf("keeping none removes every segment, not the active file: %d %v", n, err)
	}
	if res, err := Verify(dir, key()); err != nil || res.LastSeq != 61 {
		t.Errorf("%+v %v", res, err)
	}
}

func TestPrunedRecordsCannotBeFoundButTheBaseAnchorCan(t *testing.T) {
	l, dir := smallLog(t, 60)
	rs, _ := Read(dir, key(), MaxRead)
	_ = l.Close()
	byseq := map[uint64]string{}
	for _, r := range rs {
		byseq[r.Seq] = r.MAC
	}
	segs := segmentFiles(t, dir)
	if _, err := Prune(dir, key(), 1); err != nil {
		t.Fatal(err)
	}
	last := segmentFiles(t, dir)[0].FirstSeq
	if _, err := VerifyAnchored(dir, key(), Anchor{Seq: 60, MAC: byseq[60]}); err != nil {
		t.Errorf("a record that is still there: %v", err)
	}
	if _, err := VerifyAnchored(dir, key(), Anchor{Seq: last - 1, MAC: byseq[last-1]}); err != nil {
		t.Errorf("the newest pruned record is the base and still anchors: %v", err)
	}
	if _, err := VerifyAnchored(dir, key(), Anchor{Seq: segs[0].FirstSeq, MAC: byseq[segs[0].FirstSeq]}); err == nil {
		t.Error("a pruned record cannot be shown to be in the log")
	}
}

func TestAPrunedLogWithoutItsBaseOrWithAnotherBaseIsRefused(t *testing.T) {
	setup := func() string {
		l, dir := smallLog(t, 60)
		_ = l.Close()
		if _, err := Prune(dir, key(), 1); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir := setup()
	if err := os.Remove(filepath.Join(dir, BaseFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, key()); err == nil {
		t.Error("segments were removed and the base was too: that is a truncated log")
	}
	dir = setup()
	p := filepath.Join(dir, BaseFile)
	b, _ := os.ReadFile(p) //nolint:gosec // test path
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), `"seq":`, `"seq":1`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, key()); err == nil {
		t.Error("a changed base verified")
	}
	dir = setup()
	if _, err := Verify(dir, []byte(strings.Repeat("k", 32))); err == nil {
		t.Error("another key verified")
	}
}

func TestACrashDuringPruneLeavesALogThatVerifiesAndIsCleanedAtOpen(t *testing.T) {
	l, dir := smallLog(t, 60)
	_ = l.Close()
	segs := segmentFiles(t, dir)
	keepFrom := len(segs) - 2
	// save the oldest segments, prune, then put them back: the state after "base written, nothing deleted yet"
	saved := map[string][]byte{}
	for _, s := range segs[:keepFrom] {
		b, err := os.ReadFile(filepath.Join(dir, s.Name)) //nolint:gosec // test path
		if err != nil {
			t.Fatal(err)
		}
		saved[s.Name] = b
	}
	if _, err := Prune(dir, key(), 2); err != nil {
		t.Fatal(err)
	}
	for name, b := range saved {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if res, err := Verify(dir, key()); err != nil || res.LastSeq != 60 {
		t.Fatalf("leftover old segments must not matter to a reader: %+v %v", res, err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	_ = l2.Close()
	if got := len(segmentFiles(t, dir)); got != 2 {
		t.Errorf("%d segments left after Open: the leftovers of the prune were not removed", got)
	}
}

func TestPruneRefusesWhileTheServiceRunsAndOnABadLogAndBadArguments(t *testing.T) {
	l, dir := smallLog(t, 30)
	if _, err := Prune(dir, key(), 1); err == nil {
		t.Error("a prune ran beside the service")
	}
	_ = l.Close()
	if _, err := Prune(dir, key(), -1); err == nil {
		t.Error("a negative number of segments to keep")
	}
	segs := segmentFiles(t, dir)
	p := filepath.Join(dir, segs[1].Name)
	b, _ := os.ReadFile(p) //nolint:gosec // test path
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "config.edit", "config.edix", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Prune(dir, key(), 1); err == nil {
		t.Error("a log that does not verify was pruned")
	}
	if got := len(segmentFiles(t, dir)); got != len(segs) {
		t.Errorf("segments were removed from a log that does not verify: %d of %d", got, len(segs))
	}
}

// ---- the review's findings -----------------------------------------------------------------------

func TestAnAnchorIsMatchedAgainstTheBaseOfTheSamePass(t *testing.T) {
	l, dir := smallLog(t, 60)
	_ = l.Close()
	if _, err := Prune(dir, key(), 3); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(filepath.Join(dir, BaseFile)) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	var b1 base
	if err := json.Unmarshal(old, &b1); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	if err := l2.SetSegmentLimit(MinSegmentBytes); err != nil {
		t.Fatal(err)
	}
	appendN(t, l2, 40)
	_ = l2.Close()
	if _, err := Prune(dir, key(), 1); err != nil {
		t.Fatal(err)
	}
	// the older base names a record the log no longer has; planting it just after the pass read the base must not make that anchor pass
	testHookAfterBase = func() {
		if err := os.WriteFile(filepath.Join(dir, BaseFile), old, 0o600); err != nil { //nolint:gosec // test path
			t.Error(err)
		}
	}
	defer func() { testHookAfterBase = nil }()
	if _, err := VerifyAnchored(dir, key(), Anchor{Seq: b1.Seq, MAC: b1.Last}); err == nil {
		t.Error("an anchor on a record an older base names was accepted")
	}
}

func TestOpenAndPruneRefuseALockOnAFileThatIsNoLongerTheLog(t *testing.T) {
	l, dir := smallLog(t, 3)
	_ = l.Close()
	// between opening audit.log and locking it, the service rotates: what B has locked is now a segment
	testHookAfterLock = func() {
		if err := os.Rename(filepath.Join(dir, LogFile), filepath.Join(dir, "moved")); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(filepath.Join(dir, LogFile), nil, 0o600); err != nil {
			t.Error(err)
		}
	}
	if l2, err := Open(dir, key()); err == nil {
		_ = l2.Close()
		t.Error("Open kept a lock on a file that is not audit.log any more")
	}
	if _, err := Prune(dir, key(), 0); err == nil {
		t.Error("Prune kept a lock on a file that is not audit.log any more")
	}
	testHookAfterLock = nil
}

func TestVerifyDuringARotationThatHappensAfterItOpenedTheLogGivesNoFalseAlarm(t *testing.T) {
	l, dir := open(t)
	appendN(t, l, 5)
	rotated := false
	testHookAfterCheckpoint = func() { // the service rotates and writes the next record right after the verifier read the checkpoint
		if rotated {
			return
		}
		rotated = true
		if err := l.rotateForTest(); err != nil {
			t.Error(err)
		}
		appendN(t, l, 1)
	}
	defer func() { testHookAfterCheckpoint = nil }()
	if res, err := Verify(dir, key()); err != nil {
		t.Fatalf("a false alarm: %v", err)
	} else if res.LastSeq < 5 {
		t.Errorf("%+v", res)
	}
}

func TestAFifoInPlaceOfALogFileIsRefusedNotWaitedFor(t *testing.T) {
	for _, name := range []string{BaseFile, CheckpointFile, segmentName(1)} {
		l, dir := smallLog(t, 5)
		_ = l.Close()
		p := filepath.Join(dir, name)
		_ = os.Remove(p)
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Skip("no FIFOs here")
		}
		done := make(chan error, 1)
		go func() {
			_, err := Verify(dir, key())
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: a FIFO verified", name)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: verification waits on a FIFO", name)
		}
	}
}

func TestARotationFindsItsOwnLinkAlreadyInPlace(t *testing.T) {
	l, dir := open(t)
	if err := l.SetSegmentLimit(MinSegmentBytes); err != nil {
		t.Fatal(err)
	}
	appendN(t, l, 2)
	// an earlier attempt linked the segment and then failed to rename; the link is the active file itself
	if err := os.Link(filepath.Join(dir, LogFile), filepath.Join(dir, segmentName(1))); err != nil {
		t.Fatal(err)
	}
	if err := l.rotateForTest(); err != nil {
		t.Fatalf("a rotation that finds its own link must finish: %v", err)
	}
	if got := segmentFiles(t, dir); len(got) != 1 || got[0].FirstSeq != 1 {
		t.Errorf("%+v", got)
	}
	appendN(t, l, 1)
	if res, err := Verify(dir, key()); err != nil || res.Records != 3 {
		t.Errorf("%+v %v", res, err)
	}
}

// ---- reading the records after a given one (the forwarder's way in) -------------------------------

func TestRecordsAfterReadsInOrderAcrossSegmentsAndChecksTheChain(t *testing.T) {
	l, _ := smallLog(t, 50)
	all, err := l.RecordsAfter(0, "", 1000)
	if err != nil || len(all) != 50 || all[0].Seq != 1 || all[49].Seq != 50 {
		t.Fatalf("%d %v", len(all), err)
	}
	got, err := l.RecordsAfter(17, all[16].MAC, 10)
	if err != nil || len(got) != 10 || got[0].Seq != 18 || got[9].Seq != 27 {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := l.RecordsAfter(50, all[49].MAC, 10); err != nil || len(got) != 0 {
		t.Errorf("nothing after the last: %v %v", got, err)
	}
	if _, err := l.RecordsAfter(17, all[3].MAC, 10); err == nil {
		t.Error("a record that does not follow the one the caller had acknowledged was returned")
	}
	if _, err := l.RecordsAfter(51, "", 10); err == nil {
		t.Error("a position past the end of the log was accepted")
	}
	if _, err := l.RecordsAfter(0, "", 0); err == nil {
		t.Error("a batch of nothing")
	}
}

func TestRecordsAfterNamesWhatAPruneRemoved(t *testing.T) {
	l, dir := smallLog(t, 60)
	_ = l.Close()
	if _, err := Prune(dir, key(), 1); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l2.Close() }()
	_, err = l2.RecordsAfter(2, strings.Repeat("a", 64), 10)
	var pe *PrunedError
	if !errors.As(err, &pe) || pe.First <= 3 {
		t.Fatalf("%v", err)
	}
	got, err := l2.RecordsAfter(pe.First-1, pe.PrevMAC, 5)
	if err != nil || len(got) != 5 || got[0].Seq != pe.First {
		t.Errorf("starting at the oldest record that is left: %v %v", got, err)
	}
}

func TestRecordsAfterNeverReturnsATamperedRecord(t *testing.T) {
	l, dir := smallLog(t, 30)
	segs := segmentFiles(t, dir)
	p := filepath.Join(dir, segs[0].Name)
	b, _ := os.ReadFile(p)                                                                                                  //nolint:gosec // test path
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "config.edit.2", "config.edit.Y", 1)), 0o600); err != nil { //nolint:gosec // test path
		t.Fatal(err)
	}
	if _, err := l.RecordsAfter(0, "", 100); err == nil {
		t.Error("a changed record was handed out")
	}
}

func TestChangedSignalsEveryAppend(t *testing.T) {
	l, _ := open(t)
	select {
	case <-l.Changed():
		t.Fatal("a signal before any record")
	default:
	}
	appendN(t, l, 3)
	select {
	case <-l.Changed():
	case <-time.After(time.Second):
		t.Fatal("no signal after records")
	}
	select {
	case <-l.Changed():
		t.Error("one signal covers the records written since the last one")
	default:
	}
}

// ---- the forwarding review's findings -------------------------------------------------------------

func TestRecordsAfterNeedsTheMACOfTheRecordItFollowsAndChecksIt(t *testing.T) {
	l, _ := smallLog(t, 40)
	all, _ := l.RecordsAfter(0, "", 1000)
	if _, err := l.RecordsAfter(10, "", 5); err == nil {
		t.Error("a position past the start without the MAC of its record: the first record would follow nothing")
	}
	if _, err := l.RecordsAfter(0, all[0].MAC, 5); err == nil {
		t.Error("position 0 takes no MAC")
	}
	if _, err := l.RecordsAfter(40, all[38].MAC, 5); err == nil {
		t.Error("at the end of the log the MAC given was not compared with the newest record's")
	}
	if got, err := l.RecordsAfter(40, all[39].MAC, 5); err != nil || len(got) != 0 {
		t.Errorf("%v %v", got, err)
	}
}

func TestRecordsAfterChecksTheMACAtThePrunedBaseToo(t *testing.T) {
	l, dir := smallLog(t, 60)
	_ = l.Close()
	if _, err := Prune(dir, key(), 1); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(dir, key())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l2.Close() }()
	var pe *PrunedError
	if _, err := l2.RecordsAfter(1, strings.Repeat("a", 64), 5); !errors.As(err, &pe) {
		t.Fatal(err)
	}
	if _, err := l2.RecordsAfter(pe.First-1, strings.Repeat("e", 64), 5); err == nil {
		t.Error("a MAC that is not the base's was accepted at the base")
	}
	if got, err := l2.RecordsAfter(pe.First-1, pe.PrevMAC, 5); err != nil || len(got) != 5 {
		t.Errorf("%v %v", got, err)
	}
}

func TestRecordsAfterRefusesASealedSegmentThatEndsInHalfARecord(t *testing.T) {
	l, dir := smallLog(t, 30)
	segs := segmentFiles(t, dir)
	f, err := os.OpenFile(filepath.Join(dir, segs[0].Name), os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":`); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := l.RecordsAfter(0, "", 1000); err == nil {
		t.Error("records after a cut-short segment were handed out as if nothing were missing")
	}
}

func TestSequentialBatchesReuseTheirPlaceInsteadOfScanningAgain(t *testing.T) {
	l, _ := smallLog(t, 200)
	var prev string
	var after uint64
	n := 0
	for {
		got, err := l.RecordsAfter(after, prev, 7)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 {
			break
		}
		for _, r := range got {
			if r.Seq != after+1 {
				t.Fatalf("record %d after %d", r.Seq, after)
			}
			after, prev = r.Seq, r.MAC
			n++
		}
	}
	if n != 200 {
		t.Errorf("%d records", n)
	}
	if l.tailReuse < 20 {
		t.Errorf("only %d of the batches continued where the one before ended", l.tailReuse)
	}
	// a record written meanwhile is found too, in the active file
	appendN(t, l, 2)
	got, err := l.RecordsAfter(after, prev, 7)
	if err != nil || len(got) != 2 || got[0].Seq != 201 {
		t.Errorf("%v %v", got, err)
	}
}

func TestSignSealsDataWithTheLogKeyAndALabel(t *testing.T) {
	l, _ := open(t)
	a := l.Sign("forward", "5", "abc")
	if a == "" || a != l.Sign("forward", "5", "abc") {
		t.Error("not stable")
	}
	for name, other := range map[string]string{"label": l.Sign("other", "5", "abc"), "part": l.Sign("forward", "6", "abc"), "split": l.Sign("forward", "5a", "bc")} {
		if other == a {
			t.Errorf("a different %s gives the same seal", name)
		}
	}
}

func TestWalkSaysWhenThePrefixOfTheLogWasPruned(t *testing.T) {
	l, dir := smallLog(t, 60)
	_ = l.Close()
	var first uint64
	if pruned, err := Walk(dir, key(), func(r Record) {
		if first == 0 {
			first = r.Seq
		}
	}); err != nil || pruned || first != 1 {
		t.Fatalf("%v %v %d", pruned, err, first)
	}
	if _, err := Prune(dir, key(), 2); err != nil {
		t.Fatal(err)
	}
	first = 0
	pruned, err := Walk(dir, key(), func(r Record) {
		if first == 0 {
			first = r.Seq
		}
	})
	if err != nil || !pruned || first <= 1 {
		t.Errorf("a pruned log: %v %v first %d", pruned, err, first)
	}
}
