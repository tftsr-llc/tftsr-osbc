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
}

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
	code := run(args, &out, &errb, env{now: time.Now, serve: s.serve})
	return code, out.String() + errb.String()
}

func TestRunServesTheNodeOfTheRuntimeFile(t *testing.T) {
	_, args := lab(t)
	s := &served{}
	code, out := exec(t, s, args...)
	if code != 0 || !s.called {
		t.Fatalf("%d %s", code, out)
	}
	if s.rt.NodeID != 1 || len(s.w.Key) != ha.KeySize || s.w.Epoch == 0 || s.w.Alarms == nil || s.w.Logf == nil {
		t.Errorf("%+v %+v", s.rt, s.w)
	}
}

func TestEachStartHasAHigherEpoch(t *testing.T) {
	_, args := lab(t)
	s := &served{}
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
		s := &served{}
		if code, out := exec(t, s, args...); code != 1 || s.called {
			t.Errorf("%s: %d %v %s", name, code, s.called, out)
		}
	}
}

func TestUsage(t *testing.T) {
	s := &served{}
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
	s := &served{}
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
