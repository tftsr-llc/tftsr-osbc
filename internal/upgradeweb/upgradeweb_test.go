// SPDX-License-Identifier: AGPL-3.0-only

package upgradeweb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func newSpool(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(d, 0o750); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestUploadInChunksGivesTheHashOfTheWholeImage(t *testing.T) {
	s := &Stager{Dir: newSpool(t), MaxSize: 1 << 20}
	img := bytes.Repeat([]byte("osbc-release"), 1000)
	if err := s.Begin(); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Append(0, img[:5000]); err != nil || n != 5000 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := s.Append(4000, img[5000:]); !errors.Is(err, ErrOffset) {
		t.Errorf("a chunk that does not follow the last: %v", err)
	}
	if _, err := s.Append(5000, img[5000:]); err != nil {
		t.Fatal(err)
	}
	m, err := s.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if m.SHA256 != sum(img) || m.Size != int64(len(img)) {
		t.Errorf("%+v", m)
	}
	got, err := s.Medium()
	if err != nil || got != m {
		t.Errorf("%+v %v", got, err)
	}
}

func TestUploadRefusesWhatIsTooBigAndWhatIsNotBegun(t *testing.T) {
	s := &Stager{Dir: newSpool(t), MaxSize: 100}
	if _, err := s.Append(0, []byte("x")); !errors.Is(err, ErrNotBegun) {
		t.Errorf("no upload begun: %v", err)
	}
	if _, err := s.Finish(); !errors.Is(err, ErrNotBegun) {
		t.Errorf("no upload begun: %v", err)
	}
	if err := s.Begin(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(0, make([]byte, 101)); !errors.Is(err, ErrTooBig) {
		t.Errorf("over the limit: %v", err)
	}
	if _, err := s.Append(0, nil); err == nil {
		t.Errorf("an empty chunk")
	}
	if _, err := s.Finish(); err == nil {
		t.Errorf("an empty image")
	}
}

func TestBeginStartsAgainAndForgetsTheOldImage(t *testing.T) {
	s := &Stager{Dir: newSpool(t), MaxSize: 1 << 20}
	_ = s.Begin()
	_, _ = s.Append(0, []byte("one"))
	if _, err := s.Finish(); err != nil {
		t.Fatal(err)
	}
	if err := s.Begin(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Medium(); !errors.Is(err, ErrNoMedium) {
		t.Errorf("the old image is still there: %v", err)
	}
	if err := s.Discard(); err != nil {
		t.Error(err)
	}
}

func TestARequestIsWrittenOnceAndOnlyWhileNothingRuns(t *testing.T) {
	d := newSpool(t)
	s := &Stager{Dir: d, MaxSize: 1 << 20}
	_ = s.Begin()
	_, _ = s.Append(0, []byte("image"))
	m, _ := s.Finish()
	if _, err := s.Ask(Request{Op: "apply", SHA256: strings.Repeat("0", 64)}); !errors.Is(err, ErrWrongImage) {
		t.Errorf("another hash than the staged image: %v", err)
	}
	if _, err := s.Ask(Request{Op: "format", SHA256: m.SHA256}); err == nil {
		t.Errorf("an operation that is not verify or apply")
	}
	if _, err := s.Ask(Request{Op: "apply", SHA256: m.SHA256, DrainWaitSeconds: -1}); err == nil {
		t.Errorf("a negative wait")
	}
	if _, err := s.Ask(Request{Op: "apply", SHA256: m.SHA256, DrainWaitSeconds: 90000}); err == nil {
		t.Errorf("a wait over a day")
	}
	id, err := s.Ask(Request{Op: "verify", SHA256: m.SHA256})
	if err != nil || len(id) != 32 {
		t.Fatalf("%q %v", id, err)
	}
	fi, err := os.Stat(filepath.Join(d, RequestFile))
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", fi, err)
	}
	if _, err := s.Ask(Request{Op: "verify", SHA256: m.SHA256}); !errors.Is(err, ErrBusy) {
		t.Errorf("a second request while the first waits: %v", err)
	}
	if err := s.Discard(); !errors.Is(err, ErrBusy) {
		t.Errorf("the image under a request is not discarded: %v", err)
	}
}

// ---- the helper's side

type fakeEnv struct {
	mounted []string
	unmount int
	ran     [][]string
	mountE  error
	runOut  string
	runE    error
	env     Env
}

// fakeNow is the helper's clock in these tests; a request that is staged is written at that time.
var fakeNow = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

func newFake(t *testing.T) (*fakeEnv, string) {
	t.Helper()
	f := &fakeEnv{}
	work := filepath.Join(t.TempDir(), "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	mp := filepath.Join(t.TempDir(), "mnt")
	_ = os.Mkdir(mp, 0o700)
	f.env = Env{
		Work: work, MountPoint: mp, Owner: os.Geteuid(),
		Mount:   func(image, point string) error { f.mounted = append(f.mounted, image); return f.mountE },
		Unmount: func(point string) error { f.unmount++; return nil },
		Run:     func(args []string) (string, error) { f.ran = append(f.ran, args); return f.runOut, f.runE },
		Now:     func() time.Time { return fakeNow },
	}
	return f, work
}

func stage(t *testing.T, d string, img []byte, op string, extra func(*Request)) Medium {
	t.Helper()
	s := &Stager{Dir: d, MaxSize: 1 << 20}
	_ = s.Begin()
	_, _ = s.Append(0, img)
	m, err := s.Finish()
	if err != nil {
		t.Fatal(err)
	}
	r := Request{Op: op, SHA256: m.SHA256}
	if extra != nil {
		extra(&r)
	}
	if _, err := s.Ask(r); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(d, RequestFile), fakeNow, fakeNow); err != nil {
		t.Fatal(err)
	}
	return m
}

func status(t *testing.T, d string) Status {
	t.Helper()
	st, err := (&Stager{Dir: d}).Status()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestHelperVerifiesAMountedCopyNeverTheFileTheServiceCanChange(t *testing.T) {
	d := newSpool(t)
	f, work := newFake(t)
	stage(t, d, []byte("image-bytes"), "verify", nil)
	f.runOut = "the medium is good: release 1.2.3"
	if err := Handle(d, f.env); err != nil {
		t.Fatal(err)
	}
	if len(f.mounted) != 1 || !strings.HasPrefix(f.mounted[0], work) {
		t.Errorf("the image mounted is not the helper's own copy: %v", f.mounted)
	}
	if f.unmount != 1 {
		t.Errorf("unmounted %d times", f.unmount)
	}
	if len(f.ran) != 1 || f.ran[0][0] != "verify" || f.ran[0][1] != "-iso" || f.ran[0][2] != f.env.MountPoint {
		t.Errorf("ran %v", f.ran)
	}
	st := status(t, d)
	if st.State != StateVerified || !strings.Contains(strings.Join(st.Output, "\n"), "release 1.2.3") {
		t.Errorf("%+v", st)
	}
	if _, err := os.Stat(filepath.Join(work, "medium.iso")); err == nil {
		t.Errorf("the helper's copy of the image is removed after the run")
	}
}

func TestHelperSaysThatItIsATestMedium(t *testing.T) {
	for _, run := range []error{nil, errors.New("exit status 1")} {
		d := newSpool(t)
		f, _ := newFake(t)
		stage(t, d, []byte("image-bytes"), "verify", nil)
		f.runOut, f.runE = "osbc-upgrade: "+upgrade.TestMark+" and more\n", run
		if err := Handle(d, f.env); err != nil {
			t.Fatal(err)
		}
		if st := status(t, d); !st.Test {
			t.Errorf("%+v", st)
		}
		if slices.Contains(f.ran[0], "-test-medium") {
			t.Error("the web interface takes a test medium by itself")
		}
	}
}

func TestHelperRefusesAnImageThatIsNotTheOneAskedAbout(t *testing.T) {
	d := newSpool(t)
	f, _ := newFake(t)
	stage(t, d, []byte("image-bytes"), "apply", nil)
	// the service's file is changed after the request was made
	if err := os.WriteFile(filepath.Join(d, MediumFile), []byte("another image"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = Handle(d, f.env)
	if len(f.mounted) != 0 || len(f.ran) != 0 {
		t.Errorf("an image that does not match was used: %v %v", f.mounted, f.ran)
	}
	if st := status(t, d); st.State != StateFailed || !strings.Contains(st.Detail, "does not match") {
		t.Errorf("%+v", st)
	}
}

func TestHelperApplyPassesOnlyTheWaitAndTheDropFlag(t *testing.T) {
	d := newSpool(t)
	f, _ := newFake(t)
	stage(t, d, []byte("img"), "apply", func(r *Request) { r.DrainWaitSeconds = 600; r.DropCalls = true })
	if err := Handle(d, f.env); err != nil {
		t.Fatal(err)
	}
	want := []string{"apply", "-iso", f.env.MountPoint, "-drain-wait", "600s", "-drop-calls"}
	if len(f.ran) != 1 || strings.Join(f.ran[0], " ") != strings.Join(want, " ") {
		t.Errorf("ran %v", f.ran)
	}
	if st := status(t, d); st.State != StateDone {
		t.Errorf("%+v", st)
	}
	if _, err := os.Stat(filepath.Join(d, MediumFile)); !os.IsNotExist(err) {
		t.Errorf("the uploaded file is gone after an apply: %v", err)
	}
}

func TestHelperSaysWhyItFailedAndStillUnmounts(t *testing.T) {
	d := newSpool(t)
	f, _ := newFake(t)
	stage(t, d, []byte("img"), "apply", nil)
	f.runOut, f.runE = "the manifest signature does not verify", errors.New("exit status 1")
	_ = Handle(d, f.env)
	st := status(t, d)
	if st.State != StateFailed || !strings.Contains(strings.Join(st.Output, " "), "signature") {
		t.Errorf("%+v", st)
	}
	if f.unmount != 1 {
		t.Errorf("unmounted %d times", f.unmount)
	}
}

func TestHelperDoesNotTrustARequestFromAnotherUser(t *testing.T) {
	d := newSpool(t)
	f, _ := newFake(t)
	stage(t, d, []byte("img"), "verify", nil)
	f.env.Owner = os.Geteuid() + 1 // the files are not that user's
	if err := Handle(d, f.env); err == nil {
		t.Error("a request that is not the service user's was taken")
	}
	if len(f.mounted) != 0 || len(f.ran) != 0 {
		t.Errorf("acted: %v %v", f.mounted, f.ran)
	}
}

func TestHelperRefusesARequestWithUnknownFieldsOrABadOperation(t *testing.T) {
	d := newSpool(t)
	f, _ := newFake(t)
	for _, body := range []string{
		`{"id":"` + strings.Repeat("a", 32) + `","op":"apply","sha256":"` + strings.Repeat("a", 64) + `","iso":"/etc"}`,
		`{"id":"` + strings.Repeat("a", 32) + `","op":"rm","sha256":"` + strings.Repeat("a", 64) + `"}`,
		`{"id":"x","op":"apply","sha256":"` + strings.Repeat("a", 64) + `"}`,
		`{"id":"` + strings.Repeat("a", 32) + `","op":"apply","sha256":"` + strings.Repeat("a", 64) + `","drain_wait_seconds":-5}`,
		`{"id":"` + strings.Repeat("a", 32) + `","op":"apply","sha256":"zz"}`,
	} {
		if err := os.WriteFile(filepath.Join(d, RequestFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Handle(d, f.env); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
	if len(f.ran) != 0 || len(f.mounted) != 0 {
		t.Errorf("acted: %v %v", f.mounted, f.ran)
	}
}

func TestStatusIsReadOnlyFromAFileTheHelperWrote(t *testing.T) {
	d := newSpool(t)
	s := &Stager{Dir: d}
	if st, err := s.Status(); err != nil || st.State != StateNone {
		t.Errorf("%+v %v", st, err)
	}
	b, _ := json.Marshal(Status{State: StateRunning, Op: "apply"})
	_ = os.WriteFile(filepath.Join(d, StatusFile), b, 0o600)
	if st, _ := s.Status(); st.State != StateRunning {
		t.Errorf("%+v", st)
	}
	_ = os.WriteFile(filepath.Join(d, StatusFile), []byte(`{"state":"drop table"}`), 0o600)
	if _, err := s.Status(); err == nil {
		t.Error("a state that is not one of ours")
	}
}

func TestARunningStatusThatNeverEndedIsInterruptedNotForever(t *testing.T) {
	d := newSpool(t)
	root, err := os.OpenRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-30 * time.Hour).UTC()
	if err := writeStatus(root, Status{State: StateRunning, Op: OpApply, Started: &old}); err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	s := &Stager{Dir: d, MaxSize: 1 << 20}
	st, err := s.Status()
	if err != nil || st.State != StateFailed || !strings.Contains(st.Detail, "interrupted") {
		t.Fatalf("a run that began over a day ago is over: %+v %v", st, err)
	}
	if err := s.Begin(); err != nil {
		t.Errorf("the page is not blocked for good by a run that was cut off: %v", err)
	}
	// a recent run still blocks
	root, _ = os.OpenRoot(d)
	now := time.Now().UTC()
	_ = writeStatus(root, Status{State: StateRunning, Op: OpApply, Started: &now})
	_ = root.Close()
	if err := s.Begin(); !errors.Is(err, ErrBusy) {
		t.Errorf("a run in progress blocks: %v", err)
	}
}

func TestHelperRefusesAnImageOverTheCapOrWithoutRoomForTheCopy(t *testing.T) {
	d := newSpool(t)
	f, _ := newFake(t)
	f.env.MaxSize = 4
	stage(t, d, []byte("image-bytes"), "verify", nil)
	if err := Handle(d, f.env); err != nil {
		t.Fatal(err)
	}
	if st := status(t, d); st.State != StateFailed || !strings.Contains(st.Detail, "too big") || len(f.mounted) != 0 {
		t.Errorf("over the cap: %+v mounted %v", st, f.mounted)
	}
	d = newSpool(t)
	f, _ = newFake(t)
	f.env.Free = func(string) (uint64, error) { return 1000, nil }
	stage(t, d, []byte("image-bytes"), "verify", nil)
	if err := Handle(d, f.env); err != nil {
		t.Fatal(err)
	}
	if st := status(t, d); st.State != StateFailed || !strings.Contains(st.Detail, "room") || len(f.mounted) != 0 {
		t.Errorf("no room: %+v mounted %v", st, f.mounted)
	}
}

// A forced upgrade is passed on with the phrase that was typed; osbc-upgrade judges it. Nothing else is passed in its place.
func TestHelperPassesAForcedUpgradeWithTheTypedPhraseOnly(t *testing.T) {
	d := newSpool(t)
	f, _ := newFake(t)
	stage(t, d, []byte("img"), "apply", func(r *Request) { r.ForceAccepted = upgrade.ForcePhrase })
	if err := Handle(d, f.env); err != nil {
		t.Fatal(err)
	}
	want := []string{"apply", "-iso", f.env.MountPoint, "-force", "-accept", upgrade.ForcePhrase}
	if len(f.ran) != 1 || !slices.Equal(f.ran[0], want) {
		t.Errorf("ran %q", f.ran)
	}
	for op, said := range map[string]string{"apply": "-drop-calls", "verify": upgrade.ForcePhrase} {
		d := newSpool(t)
		f, _ := newFake(t)
		stage(t, d, []byte("img"), "verify", nil)
		if err := Handle(d, f.env); err != nil {
			t.Fatal(err)
		}
		m, err := (&Stager{Dir: d}).Medium()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (&Stager{Dir: d}).Ask(Request{Op: op, SHA256: m.SHA256, ForceAccepted: said}); err == nil {
			t.Errorf("%s with %q was taken", op, said)
		}
	}
}

// The helper says to osbc-upgrade who accepted the risks and from where.
func TestHelperSaysWhoForcedTheUpgrade(t *testing.T) {
	d := newSpool(t)
	f, _ := newFake(t)
	stage(t, d, []byte("img"), "apply", func(r *Request) {
		r.ForceAccepted, r.ForceBy, r.ForceFrom = upgrade.ForcePhrase, "alice", "198.51.100.9"
	})
	if err := Handle(d, f.env); err != nil {
		t.Fatal(err)
	}
	want := []string{"apply", "-iso", f.env.MountPoint, "-force", "-accept", upgrade.ForcePhrase, "-by", "alice", "-from", "198.51.100.9"}
	if len(f.ran) != 1 || !slices.Equal(f.ran[0], want) {
		t.Errorf("ran %q", f.ran)
	}
}

// An upgrade that was not taken up at once (the host went down first) is not carried out at a later boot: nobody is there then, and it may end calls.
func TestAnApplyRequestThatIsOldIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		age    time.Duration
		forced bool
		runs   bool
	}{
		"new":                        {age: time.Minute, forced: true, runs: true},
		"old":                        {age: 6 * time.Minute, forced: true},
		"of a clock that was behind": {age: -6 * time.Minute, forced: true},
		"old and not forced":         {age: 24 * time.Hour},
		"new and not forced":         {age: time.Minute, runs: true},
	} {
		d := newSpool(t)
		f, _ := newFake(t)
		stage(t, d, []byte("img"), "apply", func(r *Request) {
			if c.forced {
				r.ForceAccepted = upgrade.ForcePhrase
			}
		})
		made := f.env.Now().Add(-c.age)
		if err := os.Chtimes(filepath.Join(d, RequestFile), made, made); err != nil {
			t.Fatal(err)
		}
		if err := Handle(d, f.env); err != nil {
			t.Fatal(err)
		}
		st := status(t, d)
		if (len(f.ran) == 1) != c.runs || !c.runs && (st.State != StateFailed || !strings.Contains(st.Detail, "ask for it again")) {
			t.Errorf("%s: ran %v, %+v", name, f.ran, st)
		}
	}
}
