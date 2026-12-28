// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// A relay that answers nothing does not hold a forced upgrade.
func TestAForcedUpgradeGoesOnWhenItIsNotKnownWhetherTheRelayCarriesAudio(t *testing.T) {
	r := newEnvRig(t)
	start := r.now
	o := r.options(false)
	o.Force, o.DrainWait = true, 0
	o.Leftovers = func() relay.Leftovers { return relay.Leftovers{Sessions: -1} }
	if err := newEnv(o).Drain(); err != nil {
		t.Fatal(err)
	}
	if took := r.now.Sub(start); took > forcedUnknownWait+15*time.Second {
		t.Errorf("after %s", took)
	}
	if !strings.Contains(r.out.String(), "upgrade-forced-past-unknown-audio") || strings.Contains(r.out.String(), "upgrade-dropping-calls") {
		t.Error(r.out.String())
	}
}

func TestAForcedUpgradeStillWaitsForWhatIsKnown(t *testing.T) {
	for name, c := range map[string]struct {
		calls int
		left  relay.Leftovers
		rpc   error
		drop  bool
		want  string
	}{
		"calls that are counted":                  {calls: 2, left: relay.Leftovers{Sessions: -1}, want: "2 calls are still up"},
		"sessions with audio":                     {left: relay.Leftovers{Sessions: 3}, want: "3 sessions"},
		"sessions with audio among the not known": {left: relay.Leftovers{Sessions: -1, Known: 2}, want: "2 sessions"},
		"and they are not dropped for that":       {left: relay.Leftovers{Sessions: -1, Known: 2}, drop: true, want: "2 sessions"},
		"calls that cannot be counted":            {left: relay.Leftovers{Sessions: -1}, rpc: errors.New("no socket"), want: "cannot be counted"},
	} {
		r := newEnvRig(t)
		r.calls, r.rpcErr = c.calls, c.rpc
		o := r.options(c.drop)
		o.Force = true
		o.Leftovers = func() relay.Leftovers { return c.left }
		err := newEnv(o).Drain()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v %s", name, err, r.out.String())
		}
		if strings.Contains(r.out.String(), "upgrade-dropping-calls") {
			t.Errorf("%s: dropped: %s", name, r.out.String())
		}
	}
}

// The refusal of a normal upgrade for this reason is told apart, so that the person can be told of the forced one.
func TestARefusalForAnUnknownRelayIsToldApart(t *testing.T) {
	for _, wait := range []time.Duration{time.Minute, 30 * time.Minute} {
		r := newEnvRig(t)
		o := r.options(false)
		o.DrainWait = wait
		o.Leftovers = func() relay.Leftovers { return relay.Leftovers{Sessions: -1} }
		if err := newEnv(o).Drain(); !errors.Is(err, upgrade.ErrRelayUnknown) {
			t.Errorf("%s: %v", wait, err)
		}
	}
	for _, left := range []relay.Leftovers{{Sessions: 1}, {Sessions: -1, Known: 1}} { // a forced one would be refused too
		r := newEnvRig(t)
		o := r.options(false)
		o.Leftovers = func() relay.Leftovers { return left }
		if err := newEnv(o).Drain(); err == nil || errors.Is(err, upgrade.ErrRelayUnknown) {
			t.Errorf("%+v: %v", left, err)
		}
	}
}

type forceRun struct {
	code         int
	out          string
	forced       bool
	envMade      bool
	auditedForce string
}

// runApply runs apply with a medium that the fake environment refuses at the lock, with cause when given.
func runApply(t *testing.T, stdin string, cause error, extra ...string) forceRun {
	t.Helper()
	iso, keys := medium(t, "2.1.0", "2.0.0")
	var res forceRun
	var out bytes.Buffer
	h := host{version: "2.0.0", arch: "x86_64", stdin: strings.NewReader(stdin), who: func() []string { return []string{"by=ada", "from=192.0.2.7"} },
		newEnv: func(_ string, _ time.Duration, _, force bool) upgrade.Env {
			res.envMade, res.forced = true, force
			if cause == nil {
				cause = errors.New("stop here")
			}
			return upgrade.Env{Lock: func() (func(), error) { return nil, cause },
				Audit: func(event string, kv ...string) {
					if event == "upgrade-forced-accepted" {
						res.auditedForce = strings.Join(kv, " ")
					}
				}}
		}}
	res.code = run(append([]string{"apply", "-iso", iso, "-keys", keys}, extra...), &out, &out, h)
	res.out = out.String()
	return res
}

func TestAForcedUpgradeOfTheCommandLineIsAcceptedByTypingThePhrase(t *testing.T) {
	for name, c := range map[string]struct {
		stdin string
		extra []string
		ok    bool
	}{
		"typed":                 {stdin: upgrade.ForcePhrase + "\n", extra: []string{"-force"}, ok: true},
		"given":                 {extra: []string{"-force", "-accept", upgrade.ForcePhrase}, ok: true},
		"nothing typed":         {stdin: "\n", extra: []string{"-force"}},
		"no input":              {extra: []string{"-force"}},
		"something else":        {stdin: "yes\n", extra: []string{"-force"}},
		"something else given":  {stdin: upgrade.ForcePhrase + "\n", extra: []string{"-force", "-accept", "yes"}},
		"not all of the phrase": {stdin: upgrade.ForcePhrase[:10] + "\n", extra: []string{"-force"}},
	} {
		got := runApply(t, c.stdin, nil, c.extra...)
		if got.forced != c.ok || got.envMade != c.ok || got.code != 1 {
			t.Errorf("%s: %+v", name, got)
		}
		if !c.ok && (!strings.Contains(got.out, "911") || !strings.Contains(got.out, upgrade.ForcePhrase) || !strings.Contains(got.out, "nothing was changed")) {
			t.Errorf("%s: %s", name, got.out)
		}
		if c.ok && (!strings.Contains(got.out, "911") || !strings.Contains(got.out, "check that the SBC and its audio work") || got.auditedForce != "by=ada from=192.0.2.7") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// An upgrade is never forced by itself, and -accept alone forces nothing.
func TestAnUpgradeIsNotForcedUnlessAsked(t *testing.T) {
	if got := runApply(t, upgrade.ForcePhrase+"\n", nil); got.forced || got.auditedForce != "" {
		t.Errorf("%+v", got)
	}
	if got := runApply(t, "", nil, "-accept", upgrade.ForcePhrase); got.code != 2 || got.envMade {
		t.Errorf("%+v", got)
	}
}

func TestARefusalForAnUnknownRelaySaysHowToForce(t *testing.T) {
	got := runApply(t, "", upgrade.ErrRelayUnknown)
	for _, want := range []string{"forced upgrade", "upgrade apply usb anyway", "upgrade apply upload anyway", "page Upgrade", "osbc-upgrade apply -iso DIR -force"} {
		if !strings.Contains(got.out, want) {
			t.Errorf("no %q in %s", want, got.out)
		}
	}
	if got := runApply(t, "", nil); strings.Contains(got.out, "-force") {
		t.Errorf("offered for another reason: %s", got.out)
	}
}

// sequence answers one look after another; the last answer stays.
func sequence(answers ...relay.Leftovers) func() relay.Leftovers {
	n := 0
	return func() relay.Leftovers {
		a := answers[min(n, len(answers)-1)]
		n++
		return a
	}
}

// Audio that was seen is not forgotten when the relay stops saying: only a complete answer takes its place.
func TestAudioThatWasSeenIsNotForgottenWhenTheRelayStopsSaying(t *testing.T) {
	gone := relay.Leftovers{Sessions: -1}
	for name, c := range map[string]struct {
		answers []relay.Leftovers
		want    string // "": the drain ends well
	}{
		"a complete count, then nothing":      {answers: []relay.Leftovers{{Sessions: 3, Emergency: 1}, gone}, want: "3 sessions of the media relay without a call record had audio when it last could say (1 of them marked 911)"},
		"a count cut short, then nothing":     {answers: []relay.Leftovers{{Sessions: -1, Known: 2}, gone}, want: "2 sessions"},
		"a later count cut shorter":           {answers: []relay.Leftovers{{Sessions: 3}, {Sessions: -1, Known: 1}, gone}, want: "3 sessions"},
		"nothing, then audio, then nothing":   {answers: []relay.Leftovers{gone, gone, {Sessions: 2}, gone}, want: "2 sessions"},
		"a complete answer says they ended":   {answers: []relay.Leftovers{{Sessions: 3}, {}}},
		"and after a time of not saying":      {answers: []relay.Leftovers{{Sessions: 3}, gone, gone, {}}},
		"a complete count with fewer of them": {answers: []relay.Leftovers{{Sessions: 3}, {Sessions: 1}, gone}, want: "1 sessions"},
	} {
		for _, force := range []bool{true, false} {
			for _, wait := range []time.Duration{time.Minute, 30 * time.Minute} {
				r := newEnvRig(t)
				start := r.now
				o := r.options(true)
				o.Force, o.DrainWait, o.Leftovers = force, wait, sequence(c.answers...)
				err := newEnv(o).Drain()
				switch {
				case c.want == "":
					if err != nil {
						t.Errorf("%s (force %v, %s): %v", name, force, wait, err)
					}
				case err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "has not said since that they ended") || !errors.Is(err, upgrade.ErrAudioSeen) || errors.Is(err, upgrade.ErrRelayUnknown):
					t.Errorf("%s (force %v, %s): %v %s", name, force, wait, err, r.out.String())
				case r.now.Sub(start) > unknownWait+time.Minute:
					t.Errorf("%s: the node refused calls for %s", name, r.now.Sub(start))
				}
				if strings.Contains(r.out.String(), "upgrade-dropping-calls") || strings.Contains(r.out.String(), "forced-past") {
					t.Errorf("%s (force %v, %s): %s", name, force, wait, r.out.String())
				}
			}
		}
	}
}

// Force passes over a relay only when it has gone on saying nothing for a while, however short the wait for the calls is.
func TestForceWaitsForTheRelayToStayUnknown(t *testing.T) {
	for _, wait := range []time.Duration{0, time.Second, 30 * time.Minute} {
		r := newEnvRig(t)
		start := r.now
		o := r.options(false)
		o.Force, o.DrainWait = true, wait
		o.Leftovers = func() relay.Leftovers { return relay.Leftovers{Sessions: -1} }
		if err := newEnv(o).Drain(); err != nil {
			t.Fatalf("%s: %v", wait, err)
		}
		if took := r.now.Sub(start); took < forcedUnknownWait || took > forcedUnknownWait+15*time.Second {
			t.Errorf("%s: after %s", wait, took)
		}
	}
	// an answer within that time is taken as it is
	r := newEnvRig(t)
	o := r.options(false)
	o.Force, o.DrainWait = true, 0
	gone := relay.Leftovers{Sessions: -1}
	o.Leftovers = sequence(gone, gone, gone, relay.Leftovers{Sessions: 2})
	if err := newEnv(o).Drain(); err == nil || !strings.Contains(err.Error(), "2 sessions") {
		t.Errorf("%v %s", err, r.out.String())
	}
}

// Every event of a run is written to the system journal, not only to the output, which nothing keeps once a session ends.
func TestEveryEventIsWrittenToTheJournal(t *testing.T) {
	r := newEnvRig(t)
	var journal []string
	o := r.options(false)
	o.Journal = func(line string) error { journal = append(journal, line); return nil }
	env := newEnv(o)
	env.Audit("upgrade-start", "from=1.0.0", "to=1.1.0")
	env.Audit("rollback-start", "cause=the services did not restart", "to=1.0.0")
	env.Audit("rollback-done", "version=1.0.0")
	want := []string{`osbc-upgrade: upgrade-start from="1.0.0" to="1.1.0"`,
		`osbc-upgrade: rollback-start cause="the services did not restart" to="1.0.0"`,
		`osbc-upgrade: rollback-done version="1.0.0"`}
	if !slices.Equal(journal, want) {
		t.Errorf("%q", journal)
	}
	for _, l := range want {
		if !strings.Contains(r.out.String(), l+"\n") {
			t.Errorf("not printed: %q", l)
		}
	}
	// a journal that takes nothing is said once and not tried again (each try can take seconds while the node is quiesced), and every event is still printed
	tries := 0
	o.Journal = func(string) error { tries++; return errors.New("no socket") }
	r.out.Reset()
	env = newEnv(o)
	env.Audit("upgrade-start")
	env.Audit("upgrade-done")
	if out := r.out.String(); strings.Count(out, "did not reach the system journal") != 1 || !strings.Contains(out, "upgrade-done") {
		t.Error(out)
	}
	if tries != 1 {
		t.Errorf("tried %d times", tries)
	}
}

// Under systemd the output of a unit is the journal already: a second line would be a double.
func TestOutputThatIsTheJournalIsNotWrittenTwice(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	stream := fmt.Sprintf("%d:%d", st.Dev, st.Ino)
	if !isJournal(f, stream) {
		t.Error("the stream of the journal is not known")
	}
	// the variable is inherited by a program whose output goes elsewhere
	for _, other := range []string{"", "1:2", "junk"} {
		if isJournal(f, other) {
			t.Errorf("%q", other)
		}
	}
}

// The reason of a restart that failed is said once, not by the step and again by what it calls.
func TestARestartThatFailedIsSaidOnce(t *testing.T) {
	r := newEnvRig(t)
	r.errs["systemctl restart"] = errors.New("exit status 1")
	err := r.env(false).Restart(upgrade.Services{})
	if err == nil || strings.Contains(err.Error(), "services did not restart") || !strings.Contains(err.Error(), "exit status 1") {
		t.Errorf("%v", err)
	}
}

func TestALineOfTheJournalGoesToTheSystemLog(t *testing.T) {
	t.Chdir(t.TempDir()) // the path of a socket is short
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: "log", Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := journalTo("log")("osbc-upgrade: upgrade-forced-accepted by=\"ada\""); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 512)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(b)
	if err != nil || string(b[:n]) != "<85>osbc-upgrade: upgrade-forced-accepted by=\"ada\"" {
		t.Errorf("%v %q", err, b[:n])
	}
}

// The helper of the web interface says for whom it runs; without that the environment does.
func TestWhoAcceptedAndFromWhereAreTakenFromTheCaller(t *testing.T) {
	got := runApply(t, "", nil, "-force", "-accept", upgrade.ForcePhrase, "-by", "alice", "-from", "198.51.100.9")
	if got.auditedForce != "by=alice from=198.51.100.9" {
		t.Errorf("%+v", got)
	}
	if got := runApply(t, "", nil, "-by", "alice"); got.code != 2 || got.envMade {
		t.Errorf("%+v", got)
	}
	t.Setenv("SUDO_USER", "ada")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("OSBC_SOURCE", "console tty1")
	if got := strings.Join(asker(), " "); got != "by=ada from=console tty1" {
		t.Error(got)
	}
}

// What audio was seen is said in plain words, with what a new forced run would do.
func TestARefusalForAudioThatWasSeenSaysWhatANewForcedRunDoes(t *testing.T) {
	for _, extra := range [][]string{nil, {"-force", "-accept", upgrade.ForcePhrase}} {
		got := runApply(t, "", upgrade.AudioSeen(errors.New("3 sessions had audio")), extra...)
		for _, want := range []string{"Nothing was changed", "A new forced upgrade does not know of those sessions", "can cut their audio"} {
			if !strings.Contains(got.out, want) {
				t.Errorf("%v: no %q in %s", extra, want, got.out)
			}
		}
	}
}
