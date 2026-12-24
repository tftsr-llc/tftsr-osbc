// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type fakeSession struct {
	Session
	rig  *rig
	ends []string
}

func newSession(t *testing.T, lines ...string) (*fakeSession, *strings.Builder) {
	t.Helper()
	var out strings.Builder
	f := &fakeSession{rig: newRig(t)}
	f.Session = Session{Console: NewConsole(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out), Env: f.rig.Env,
		Claim: func() (bool, error) { return true, nil }, Find: func() (Host, error) { return host(), nil },
		End: func(how string) error { f.ends = append(f.ends, how); return nil }}
	return f, &out
}

func TestASessionInstallsAndRestarts(t *testing.T) {
	s, out := newSession(t, append(append([]string{""}, single()...), "")...)
	if err := s.Go(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !slices.Equal(s.ends, []string{"reboot"}) || !strings.Contains(out.String(), "https://10.0.0.5:8443") || strings.Contains(out.String(), goodPassword) {
		t.Errorf("%v\n%s", s.ends, out)
	}
}

func TestTheInstallerOfATestMediumSaysSo(t *testing.T) {
	for _, test := range []bool{true, false} {
		s, out := newSession(t, "")
		s.Test = test
		s.Claim = func() (bool, error) { return false, nil }
		_ = s.Go(context.Background())
		if strings.Contains(out.String(), "TEST MEDIUM") != test {
			t.Errorf("%v\n%s", test, out)
		}
	}
}

// The screen and the serial line both offer the installation: only one of them does it.
func TestOnlyOneConsoleInstalls(t *testing.T) {
	s, out := newSession(t, "")
	s.Claim = func() (bool, error) { return false, nil }
	if err := s.Go(context.Background()); err == nil || len(s.rig.calls) != 0 || !strings.Contains(out.String(), "other console") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestACancelledOrFailedInstallationCanStartOver(t *testing.T) {
	in := single()
	cancel := append(slices.Clone(in[:len(in)-2]), "cancel")
	s, out := newSession(t, append(append([]string{""}, cancel...), "off")...)
	if err := s.Go(context.Background()); err != nil || len(s.rig.calls) != 0 || !slices.Equal(s.ends, []string{"poweroff"}) {
		t.Errorf("%v %v\n%s", err, s.ends, out)
	}
	lines := append(append([]string{""}, in...), "again")
	lines = append(append(lines, in...), "restart")
	s, out = newSession(t, lines...)
	s.rig.fail = "mkfs.xfs"
	if err := s.Go(context.Background()); err != nil || strings.Count(out.String(), "it failed") != 2 || !slices.Equal(s.ends, []string{"reboot"}) {
		t.Errorf("%v %v\n%s", err, s.ends, out)
	}
}

// A medium that is damaged or not signed is found before the disk is touched.
func TestABadMediumErasesNothing(t *testing.T) {
	r := newRig(t)
	r.CheckMedium = func() error { return errors.New("the medium is damaged") }
	if err := Install(context.Background(), r.Env, answers(t), nil); err == nil || len(r.calls) != 0 {
		t.Errorf("%v %v", err, r.calls)
	}
}

// Without the kept release the first upgrade would have no way back.
func TestTheReleaseIsKeptForTheWayBack(t *testing.T) {
	r := newRig(t)
	at := -1
	r.KeepRelease = func(root string) error {
		if root != r.Target {
			t.Error(root)
		}
		at = len(r.calls)
		return nil
	}
	if err := Install(context.Background(), r.Env, answers(t), nil); err != nil {
		t.Fatal(err)
	}
	if at <= r.at(t, "chroot "+r.Target+" systemd-tmpfiles ") || at > r.at(t, "setfiles ") {
		t.Errorf("the release is kept at step %d", at)
	}
	r = newRig(t)
	r.KeepRelease = func(string) error { return errors.New("no space") }
	if err := Install(context.Background(), r.Env, answers(t), nil); err == nil {
		t.Error("an installation without the kept release was called finished")
	}
}

// After a first try that failed on a disk it had begun to write, no message says that nothing was changed or erased.
func TestACancelledSecondTryDoesNotSayThatNothingWasChanged(t *testing.T) {
	in := single()
	again := append(slices.Clone(in[:len(in)-1]), "wrong", "cancel")
	s, out := newSession(t, append(append(append(append([]string{""}, in...), "again"), again...), "off")...)
	s.rig.fail = "mkfs.xfs"
	if err := s.Go(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if o := out.String(); strings.Contains(o, "nothing was") || !strings.Contains(o, "the installation was cancelled\n") || !strings.Contains(o, "that is not its name\n") {
		t.Error(o)
	}
	s, out = newSession(t, append(append([]string{""}, again...), "off")...)
	if err := s.Go(context.Background()); err != nil || !strings.Contains(out.String(), "cancelled: nothing was changed") || !strings.Contains(out.String(), "not its name: nothing was erased") {
		t.Errorf("%v\n%s", err, out)
	}
}

// The input can end, or never end, when the disk is written already: nobody is told then that nothing was changed.
func TestAnInputThatEndsBehindTheInstallationDoesNotSayThatNothingWasChanged(t *testing.T) {
	const said = "nothing was changed"
	s, out := newSession(t, append([]string{""}, single()...)...)
	if err := s.Go(context.Background()); err == nil || strings.Contains(err.Error()+out.String(), said) || !strings.Contains(out.String(), "Remove the medium") {
		t.Errorf("behind the installation: %v\n%s", err, out)
	}
	s, out = newSession(t, append([]string{""}, single()...)...)
	s.rig.fail = "mkfs.xfs"
	if err := s.Go(context.Background()); err == nil || strings.Contains(err.Error()+out.String(), said) || !strings.Contains(out.String(), "Type again") {
		t.Errorf("behind a failure: %v\n%s", err, out)
	}
}
