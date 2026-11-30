// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

type fake struct {
	got []config.Config
	err error
}

func (f *fake) Apply(c config.Config) error {
	f.got = append(f.got, c)
	return f.err
}

func cfg() config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1"}},
		Trunks:    []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp"}},
		Routes:    []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}},
	}
}

func me(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func spool(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func runCmd(f *fake, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb, func(string) applyspool.Applier { return f })
	return code, out.String(), errb.String()
}

func TestRunHandlesTheRequestAndSaysSo(t *testing.T) {
	dir := spool(t)
	f := &fake{}
	done := make(chan error, 1)
	go func() {
		done <- (&applyspool.Client{Dir: dir, Timeout: 20 * time.Second, Poll: 5 * time.Millisecond}).Apply(cfg())
	}()
	var code int
	var out, errs string
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, applyspool.RequestFile)); err == nil {
			code, out, errs = runCmd(f, "run", "-spool", dir, "-owner", me(t), "-root", t.TempDir(), "-state-dir", t.TempDir(), "-min-interval", "0s")
			break
		}
	}
	if code != 0 || !strings.Contains(out, "applied") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if err := <-done; err != nil {
		t.Errorf("the service did not get its answer: %v", err)
	}
	if len(f.got) != 1 {
		t.Errorf("%d applies", len(f.got))
	}
	// nothing to do is not a failure: the path unit may start the helper when there is nothing left
	if code, out, errs := runCmd(f, "run", "-spool", dir, "-owner", me(t), "-root", t.TempDir(), "-state-dir", t.TempDir(), "-min-interval", "0s"); code != 0 || !strings.Contains(out, "nothing to do") {
		t.Errorf("%d %q %q", code, out, errs)
	}
}

func TestARefusedConfigurationIsAnAnswerAndAFailureOfTheRun(t *testing.T) {
	dir := spool(t)
	f := &fake{err: errors.New("the kamailio check refused the configuration")}
	done := make(chan error, 1)
	go func() {
		done <- (&applyspool.Client{Dir: dir, Timeout: 20 * time.Second, Poll: 5 * time.Millisecond}).Apply(cfg())
	}()
	var code int
	var out string
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, applyspool.RequestFile)); err == nil {
			code, out, _ = runCmd(f, "run", "-spool", dir, "-owner", me(t), "-root", t.TempDir(), "-state-dir", t.TempDir(), "-min-interval", "0s")
			break
		}
	}
	if !strings.Contains(out, "refused: the kamailio check refused") {
		t.Errorf("the journal should say that and why: %q", out)
	}
	if code != 0 {
		t.Errorf("a refusal by the check is the service's answer and not a failure of the helper: %d", code)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("%v", err)
	}
}

func TestUsageAndBadArguments(t *testing.T) {
	old := spoolFaultDelay
	spoolFaultDelay = time.Millisecond
	defer func() { spoolFaultDelay = old }()
	f := &fake{}
	for name, args := range map[string][]string{
		"no command":    {},
		"a command":     {"serve"},
		"no spool":      {"run", "-owner", "root"},
		"no owner":      {"run", "-spool", "/x"},
		"unknown owner": {"run", "-spool", "/x", "-owner", "no-such-user-here"},
		"extra":         {"run", "-spool", "/x", "-owner", "root", "more"},
	} {
		if code, _, _ := runCmd(f, args...); code != 2 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _, errs := runCmd(f, "run", "-spool", filepath.Join(t.TempDir(), "none"), "-owner", me(t)); code != 1 || errs == "" {
		t.Errorf("a spool that does not exist: %d %q", code, errs)
	}
}

func TestApplyingIsRateLimitedSoACompromisedServiceCannotRestartTheSBCInALoop(t *testing.T) {
	state := t.TempDir()
	inner := &fake{}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	l := &limiter{inner: inner, file: filepath.Join(state, "last-apply"), min: 10 * time.Second, now: func() time.Time { return now }}
	if err := l.Apply(cfg()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Second)
	err := l.Apply(cfg())
	if err == nil || !strings.Contains(err.Error(), "one every 10s") || !strings.Contains(err.Error(), "7s") {
		t.Errorf("a second apply after 3 seconds: %v", err)
	}
	if len(inner.got) != 1 {
		t.Errorf("%d applies reached the real applier", len(inner.got))
	}
	now = now.Add(8 * time.Second)
	if err := l.Apply(cfg()); err != nil {
		t.Errorf("after the interval: %v", err)
	}
	// a failed apply counts too: it restarted the service as well
	inner.err = errors.New("refused")
	now = now.Add(11 * time.Second)
	_ = l.Apply(cfg())
	inner.err = nil
	now = now.Add(2 * time.Second)
	if err := l.Apply(cfg()); err == nil {
		t.Error("an apply right after a failed one")
	}
	// the time is kept across runs of the helper (it is started anew for each request)
	l2 := &limiter{inner: inner, file: l.file, min: 10 * time.Second, now: func() time.Time { return now }}
	if err := l2.Apply(cfg()); err == nil {
		t.Error("the limit did not survive a new helper process")
	}
	// a state file that is damaged does not stop applying for ever
	if err := os.WriteFile(l.file, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l2.Apply(cfg()); err != nil {
		t.Errorf("a damaged state file: %v", err)
	}
}

func TestAFaultOfTheSpoolMakesTheHelperWaitBeforeItFailsSoThePathUnitDoesNotSpin(t *testing.T) {
	old := spoolFaultDelay
	spoolFaultDelay = 150 * time.Millisecond
	defer func() { spoolFaultDelay = old }()
	dir := spool(t)
	if err := os.Chmod(dir, 0o707); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	start := time.Now()
	code, _, errs := runCmd(&fake{}, "run", "-spool", dir, "-owner", me(t), "-state-dir", t.TempDir())
	if code != 1 || errs == "" || time.Since(start) < 150*time.Millisecond {
		t.Errorf("%d %q after %s", code, errs, time.Since(start))
	}
}

func TestARequestThatIsNotHonestIsRefusedAndTheHelperGoesOnWithoutFailing(t *testing.T) {
	dir := spool(t)
	if err := os.WriteFile(filepath.Join(dir, applyspool.RequestFile), []byte("not a request"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runCmd(&fake{}, "run", "-spool", dir, "-owner", me(t), "-state-dir", t.TempDir())
	if code != 0 || !strings.Contains(errs, "refused request") {
		t.Errorf("a bad request is the request's fault: the journal says so and the unit does not fail: %d %q", code, errs)
	}
	if _, err := os.Stat(filepath.Join(dir, applyspool.RequestFile)); err == nil {
		t.Error("the request is still there")
	}
}

func TestTheJournalNamesTheConfigurationThatWasApplied(t *testing.T) {
	dir := spool(t)
	done := make(chan error, 1)
	go func() {
		done <- (&applyspool.Client{Dir: dir, Timeout: 20 * time.Second, Poll: 5 * time.Millisecond}).Apply(cfg())
	}()
	var out string
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, applyspool.RequestFile)); err == nil {
			_, out, _ = runCmd(&fake{}, "run", "-spool", dir, "-owner", me(t), "-state-dir", t.TempDir())
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "config ") || !strings.Contains(out, "applied") {
		t.Errorf("%q", out)
	}
}
