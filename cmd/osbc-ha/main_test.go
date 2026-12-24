// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

type served struct {
	called bool
	rt     ha.Runtime
	w      ha.Wiring
	err    error
	uid    int   // the user id the lookup gives
	uidErr error // or the error
	slept  time.Duration
	loop   time.Duration // the wait in a crash loop
}

func (s *served) loopWait(string, time.Time) time.Duration { return s.loop }

func (s *served) uidOf(string) (int, error) { return s.uid, s.uidErr }

func (s *served) serve(_ context.Context, rt ha.Runtime, w ha.Wiring) error {
	s.called, s.rt, s.w = true, rt, w
	return s.err
}

// lab makes a directory of the files of a node: the runtime file of the fixture configuration, a key, and a status directory.
func lab(t *testing.T) (dir string, args []string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory only the test user enters
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../internal/configdoc/testdata/v1_full.json")
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Config json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse(bytes.NewReader(env.Config))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := ha.RuntimeFrom(c)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := rt.Marshal()
	if err := os.WriteFile(filepath.Join(dir, "runtime.json"), rb, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ha.GenerateKey(filepath.Join(dir, "key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "run"), 0o755); err != nil { //nolint:gosec // a status directory others read
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "run"), 0o755); err != nil { //nolint:gosec // a status directory others read
		t.Fatal(err)
	}
	return dir, []string{"run", "-runtime", filepath.Join(dir, "runtime.json"), "-key", filepath.Join(dir, "key"), "-epoch", filepath.Join(dir, "epoch"), "-status", filepath.Join(dir, "run", "status.json")}
}

func exec(t *testing.T, s *served, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, env{now: time.Now, serve: s.serve, uidOf: s.uidOf, loopWait: s.loopWait, sleep: func(d time.Duration) { s.slept += d }})
	return code, out.String() + errb.String()
}

func TestRunServesTheNodeOfTheRuntimeFile(t *testing.T) {
	_, args := lab(t)
	s := &served{uid: 4242}
	code, out := exec(t, s, args...)
	if code != 0 || !s.called {
		t.Fatalf("%d %s", code, out)
	}
	if s.rt.NodeID != 1 || len(s.w.Key) != ha.KeySize || s.w.Epoch == 0 || s.w.Alarms == nil || s.w.Logf == nil {
		t.Errorf("%+v %+v", s.rt, s.w)
	}
	if s.w.CrashPath != "/run/osbc-ha/crashes" || s.w.OffPath != "/run/osbc-ha/peer-off" || s.w.ActivePath != "/run/osbc-ha/last-active" { // gone when the machine starts
		t.Errorf("the notes: %q %q %q", s.w.CrashPath, s.w.OffPath, s.w.ActivePath)
	}
}

func TestEachStartHasAHigherEpoch(t *testing.T) {
	_, args := lab(t)
	s := &served{uid: 4242}
	exec(t, s, args...)
	first := s.w.Epoch
	exec(t, s, args...)
	if s.w.Epoch <= first {
		t.Errorf("%d then %d", first, s.w.Epoch)
	}
}

func TestAFailureOfTheServiceIsAnExitCode(t *testing.T) {
	_, args := lab(t)
	s := &served{err: errors.New("the runner cannot run")}
	if code, out := exec(t, s, args...); code != 1 || !strings.Contains(out, "the runner cannot run") {
		t.Errorf("%d %s", code, out)
	}
	if s.slept != startWait {
		t.Errorf("a service that cannot start waits %v before the next try", s.slept)
	}
	_ = os.Remove(args[4]) // the key: it ends before it serves
	s = &served{}
	if code, _ := exec(t, s, args...); code != 1 || s.called || s.slept != startWait {
		t.Errorf("without a key: %d, waited %v", code, s.slept)
	}
	// one that ran for a while is started again at once: its peer listens
	_, args = lab(t)
	now, slept := time.Unix(1_800_000_000, 0), time.Duration(0)
	s = &served{err: errors.New("the heartbeats stopped")}
	var out bytes.Buffer
	run(args, &out, &out, env{now: func() time.Time { return now }, uidOf: s.uidOf, loopWait: s.loopWait, sleep: func(d time.Duration) { slept += d },
		serve: func(ctx context.Context, rt ha.Runtime, w ha.Wiring) error {
			now = now.Add(time.Minute)
			return s.serve(ctx, rt, w)
		}})
	if !s.called || slept != 0 {
		t.Errorf("waited %v after a minute of service", slept)
	}
}

func TestAStandbyInACrashLoopStartsLater(t *testing.T) {
	_, args := lab(t)
	s := &served{uid: 4242, loop: 2 * time.Second}
	if code, out := exec(t, s, args...); code != 0 || !s.called || s.slept != s.loop || !strings.Contains(out, "it starts in 2s") {
		t.Errorf("%d, waited %v: %s", code, s.slept, out)
	}
	s = &served{uid: 4242}
	if _, out := exec(t, s, args...); s.slept != 0 || strings.Contains(out, "crashed") {
		t.Errorf("waited %v: %s", s.slept, out)
	}
}

func TestAServiceThatEndsForNewSettingsHasAnExitCodeOfItsOwn(t *testing.T) {
	_, args := lab(t)
	s := &served{err: errors.Join(ha.ErrSettingsChanged, errors.New("and a warning"))}
	if code, _ := exec(t, s, args...); code != 75 {
		t.Errorf("%d", code)
	}
	if s.w.RuntimePath != args[2] {
		t.Errorf("the service does not watch its file: %q", s.w.RuntimePath)
	}
}

func TestRunRefusesWhatIsNotRight(t *testing.T) {
	for name, mut := range map[string]func(dir string){
		"no runtime file":                  func(dir string) { _ = os.Remove(filepath.Join(dir, "runtime.json")) },
		"a bad runtime file":               func(dir string) { _ = os.WriteFile(filepath.Join(dir, "runtime.json"), []byte(`{"node_id":1}`), 0o600) },
		"no key":                           func(dir string) { _ = os.Remove(filepath.Join(dir, "key")) },
		"a key others read":                func(dir string) { _ = os.Chmod(filepath.Join(dir, "key"), 0o644) }, //nolint:gosec // a test
		"a status directory others write":  func(dir string) { _ = os.Chmod(filepath.Join(dir, "run"), 0o777) }, //nolint:gosec // a test
		"a bad epoch file":                 func(dir string) { _ = os.WriteFile(filepath.Join(dir, "epoch"), []byte("not a number"), 0o600) },
		"a runtime file that others write": func(dir string) { _ = os.Chmod(filepath.Join(dir, "runtime.json"), 0o666) }, //nolint:gosec // a test
	} {
		dir, args := lab(t)
		mut(dir)
		s := &served{uid: 4242}
		if code, out := exec(t, s, args...); code != 1 || s.called {
			t.Errorf("%s: %d %v %s", name, code, s.called, out)
		}
	}
}

func TestUsage(t *testing.T) {
	s := &served{uid: 4242}
	for _, a := range [][]string{{}, {"nothing"}, {"run", "-bogus"}, {"run", "extra"}, {"genkey"}, {"genkey", "a", "b"}} {
		if code, _ := exec(t, s, a...); code != 2 {
			t.Errorf("%v: %d", a, code)
		}
	}
	if s.called {
		t.Error("served on a usage error")
	}
}

func TestGenkeyMakesAKeyOnceAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory only the test user enters
		t.Fatal(err)
	}
	k := filepath.Join(dir, "key")
	s := &served{uid: 4242}
	if code, out := exec(t, s, "genkey", k); code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	first, err := ha.LoadKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := exec(t, s, "genkey", k); code != 1 {
		t.Errorf("a key was made over a key: %d", code)
	}
	again, _ := ha.LoadKey(k)
	if !bytes.Equal(first, again) {
		t.Error("the key changed")
	}
}

func TestTheRelayIsSetUpForTheManagementServiceUser(t *testing.T) {
	_, args := lab(t)
	s := &served{uid: 4242}
	if code, out := exec(t, s, args...); code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	if s.w.Relay == nil || s.w.Relay.APIUID != 4242 || s.w.Relay.OutSocket != defaultOutSocket || s.w.Relay.InSocket != defaultInSocket {
		t.Fatalf("%+v", s.w.Relay)
	}
}

func TestWithoutTheUserTheNodeRunsWithoutTheRelay(t *testing.T) {
	for name, s := range map[string]*served{"unknown": {uidErr: errors.New("unknown user")}, "root": {uid: 0}} {
		_, args := lab(t)
		code, out := exec(t, s, args...)
		if code != 0 || !s.called || s.w.Relay != nil || !strings.Contains(out, "no replication relay") {
			t.Errorf("%s: %d %v %+v %s", name, code, s.called, s.w.Relay, out)
		}
	}
	_, args := lab(t)
	s := &served{uid: 4242}
	if code, _ := exec(t, s, append(args, "-api-user", "")...); code != 0 || s.w.Relay != nil {
		t.Errorf("an empty user did not turn the relay off: %+v", s.w.Relay)
	}
}

// The password of the session database is derived here, by the one program that reads the key, and printed for the installer to put into the relay's file.
func TestSessionPasswordPrintsTheDerivedPasswordAndNothingElse(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory only the test user enters
		t.Fatal(err)
	}
	k := filepath.Join(dir, "key")
	s := &served{uid: 4242}
	if code, out := exec(t, s, "genkey", k); code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	key, err := ha.LoadKey(k)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ha.SessionPassword(key)
	code, out := exec(t, s, "session-password", "-key", k)
	if code != 0 || out != want+"\n" {
		t.Fatalf("%d %q", code, out)
	}
	if code, out := exec(t, s, "session-password", "-key", filepath.Join(dir, "nokey")); code != 1 || strings.Contains(out, want) {
		t.Errorf("a missing key: %d %q", code, out)
	}
	if code, _ := exec(t, s, "session-password", "extra"); code != 2 {
		t.Errorf("usage: %d", code)
	}
	if s.called {
		t.Error("served")
	}
}

func TestSessionPasswordCanBeWrittenToAFileOthersOfTheGroupRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory only the test user enters
		t.Fatal(err)
	}
	k := filepath.Join(dir, "key")
	s := &served{uid: 4242}
	if code, out := exec(t, s, "genkey", k); code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	key, _ := ha.LoadKey(k)
	want, _ := ha.SessionPassword(key)
	out := filepath.Join(dir, "pw")
	if err := os.WriteFile(out, []byte("old\n"), 0o666); err != nil { //nolint:gosec // a test: an old file with a loose mode
		t.Fatal(err)
	}
	if code, text := exec(t, s, "session-password", "-key", k, "-out", out); code != 0 || text != "" {
		t.Fatalf("%d %q", code, text)
	}
	b, err := os.ReadFile(out) //nolint:gosec // test path
	fi, _ := os.Stat(out)
	if err != nil || string(b) != want+"\n" || fi.Mode().Perm() != 0o640 {
		t.Fatalf("%q %v %v", b, fi.Mode(), err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".osbc-pw-*")); len(m) != 0 {
		t.Errorf("left over: %v", m)
	}
	if code, _ := exec(t, s, "session-password", "-key", k, "-out", filepath.Join(dir, "nodir", "pw")); code != 1 {
		t.Errorf("an output that cannot be written: %d", code)
	}
}

// A key that cannot be read leaves no password behind: a file from an earlier key would be taken for the password of this one.
func TestSessionPasswordRemovesTheOldFileWhenTheKeyCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory only the test user enters
		t.Fatal(err)
	}
	out := filepath.Join(dir, "pw")
	if err := os.WriteFile(out, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &served{uid: 4242}
	if code, _ := exec(t, s, "session-password", "-key", filepath.Join(dir, "nokey"), "-out", out); code != 1 {
		t.Fatalf("%d", code)
	}
	if _, err := os.Lstat(out); err == nil {
		t.Error("the password of an earlier key is still there")
	}
}
