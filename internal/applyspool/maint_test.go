// SPDX-License-Identifier: AGPL-3.0-only

package applyspool

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

type maintaining struct {
	fakeApplier
	got []int // the code of each quiesce, 0 for a resume
	err error
	ids []string // the calls ended one by one
}

func (m *maintaining) Quiesce(code int) error { m.got = append(m.got, code); return m.err }
func (m *maintaining) Resume() error          { m.got = append(m.got, 0); return m.err }
func (m *maintaining) Force() error           { m.got = append(m.got, -1); return m.err }
func (m *maintaining) EndSource(a string) error {
	m.ids = append(m.ids, "source "+a)
	return m.err
}

func (m *maintaining) ReleaseSession(id, confirm, seen string) (time.Time, error) {
	m.ids = append(m.ids, "release "+id+" "+confirm+" "+seen)
	return time.Unix(1700000060, 0), m.err
}

func (m *maintaining) Leftovers() (relay.Leftovers, error) {
	m.ids = append(m.ids, "leftovers")
	return relay.Leftovers{Sessions: 3, Emergency: 1}, m.err
}

func (m *maintaining) EndCall(id string) error {
	m.ids = append(m.ids, id)
	return m.err
}

type paired struct{ error }

func (paired) Is(target error) bool { return target == ErrRefused }

func TestQuiesceAndResumeGoThroughTheSpool(t *testing.T) {
	dir := newSpool(t)
	ap := &maintaining{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: time.Minute, Poll: 5 * time.Millisecond}
	if err := c.Quiesce(486); err != nil {
		t.Fatal(err)
	}
	if err := c.Force(); err != nil {
		t.Fatal(err)
	}
	if err := c.Resume(); err != nil {
		t.Fatal(err)
	}
	if len(ap.got) != 3 || ap.got[0] != 486 || ap.got[1] != -1 || ap.got[2] != 0 || ap.n() != 0 {
		t.Fatalf("%v, %d applies", ap.got, ap.n())
	}
	ap.err = errors.New("the signalling service did not confirm it")
	if err := c.Quiesce(503); err == nil || errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "did not confirm") {
		t.Errorf("%v", err)
	}
	// a refusal (a node of a pair) is told apart from a failure
	ap.err = paired{errors.New("this host is a node of a pair")}
	if err := c.Quiesce(503); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "pair") {
		t.Errorf("%v", err)
	}
}

func TestAHelperThatDoesNotMaintainRefusesAQuiesce(t *testing.T) {
	dir := newSpool(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, &fakeApplier{})
	c := &Client{Dir: dir, Timeout: time.Minute, Poll: 5 * time.Millisecond}
	if err := c.Quiesce(503); err == nil {
		t.Fatal("taken for success")
	}
}

func TestAMaintenanceRequestThatIsNotOneIsRefused(t *testing.T) {
	id := `{"id":"` + strings.Repeat("a", 32) + `",`
	for name, body := range map[string]string{
		"quiesce with a configuration": id + `"op":"quiesce","tag":"503","config":{}}`,
		"quiesce without a code":       id + `"op":"quiesce"}`,
		"quiesce with another code":    id + `"op":"quiesce","tag":"200"}`,
		"quiesce with a padded code":   id + `"op":"quiesce","tag":"0503"}`,
		"resume with a code":           id + `"op":"resume","tag":"503"}`,
		"resume with a confirmation":   id + `"op":"resume","confirm":"x"}`,
		"a release of no session":      id + `"op":"release-session","confirm":"x"}`,
	} {
		dir := newSpool(t)
		if err := os.WriteFile(filepath.Join(dir, RequestFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ap := &maintaining{}
		if _, err := Handle(dir, ap, os.Geteuid()); err == nil || len(ap.got) != 0 || ap.n() != 0 {
			t.Errorf("%s: accepted (%v, %v)", name, err, ap.got)
		}
	}
}

func TestOneCallIsEndedThroughTheSpool(t *testing.T) {
	dir := newSpool(t)
	ap := &maintaining{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: time.Minute, Poll: 5 * time.Millisecond}
	if err := c.EndCall("a@198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if err := c.EndSource("2001:db8::1"); err != nil {
		t.Fatal(err)
	}
	if len(ap.ids) != 2 || ap.ids[0] != "a@198.51.100.1" || ap.ids[1] != "source 2001:db8::1" || ap.n() != 0 {
		t.Errorf("%q, %d applies", ap.ids, ap.n())
	}
}

func TestASessionIsReleasedThroughTheSpool(t *testing.T) {
	dir := newSpool(t)
	ap := &maintaining{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: time.Minute, Poll: 5 * time.Millisecond}
	if at, err := c.ReleaseSession("a@198.51.100.1", "CUT IT", "17"); err != nil || !at.Equal(time.Unix(1700000060, 0)) {
		t.Fatal(err)
	}
	if len(ap.ids) != 1 || ap.ids[0] != "release a@198.51.100.1 CUT IT 17" {
		t.Errorf("%q", ap.ids)
	}
}

func TestTheAudioOfSessionsWithoutADialogIsAskedThroughTheSpool(t *testing.T) {
	dir := newSpool(t)
	ap := &maintaining{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: time.Minute, Poll: 5 * time.Millisecond}
	if l, err := c.Leftovers(); err != nil || l != (relay.Leftovers{Sessions: 3, Emergency: 1}) {
		t.Fatal(l, err)
	}
	ap.err = errors.New("no")
	if _, err := c.Leftovers(); err == nil {
		t.Fatal("a helper that failed")
	}
	// nobody answers: not known
	lone := &Client{Dir: newSpool(t), Timeout: 20 * time.Millisecond, Poll: 5 * time.Millisecond}
	if _, err := lone.Leftovers(); err == nil {
		t.Fatal("no helper")
	}
}
