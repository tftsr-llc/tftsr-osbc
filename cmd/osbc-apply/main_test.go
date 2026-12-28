// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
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
	code := run(args, &out, &errb, func(string, string, io.Writer) applyspool.Applier { return f })
	return code, out.String(), errb.String()
}

func TestRunHandlesTheRequestAndSaysSo(t *testing.T) {
	dir := spool(t)
	f := &fake{}
	done := make(chan error, 1)
	go func() {
		done <- (&applyspool.Client{Dir: dir, Timeout: patience, Poll: 5 * time.Millisecond}).Apply(cfg())
	}()
	var code int
	var out, errs string
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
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
		done <- (&applyspool.Client{Dir: dir, Timeout: patience, Poll: 5 * time.Millisecond}).Apply(cfg())
	}()
	var code int
	var out string
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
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
		done <- (&applyspool.Client{Dir: dir, Timeout: patience, Poll: 5 * time.Millisecond}).Apply(cfg())
	}()
	var out string
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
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

func TestTheHelperRendersWithTheEntitlementsOfTheHostsLicense(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	file := filepath.Join(t.TempDir(), "license.lic")
	var logged strings.Builder
	get := entitlements(file, pub, func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }, func() time.Time { return now }, &logged, nil)
	if e := get(); e.Has(license.FeatureNENA) || e.MaxSessions != license.FreeSessions {
		t.Errorf("no license file: %+v", e)
	}
	blob, err := license.Sign(priv, license.Entitlements{Version: 1, ID: "l", Edition: license.EditionEnterprise, HostID: "0123456789abcdef0123456789abcdef", MaxSessions: 300,
		Features: []license.Feature{license.FeatureCore, license.FeatureNENA}, IssuedAt: now.Add(-time.Hour), Expires: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	if e := get(); !e.Has(license.FeatureNENA) || e.MaxSessions != 300 {
		t.Errorf("a license installed after the helper was written is read at the next apply: %+v", e)
	}
	// a license of another host: the free tier, and the journal says why
	other := entitlements(file, pub, func() (string, error) { return "ffffffffffffffffffffffffffffffff", nil }, func() time.Time { return now }, &logged, nil)
	if e := other(); e.Has(license.FeatureNENA) {
		t.Error("another host's license was honoured")
	}
	if !strings.Contains(logged.String(), "free tier") {
		t.Errorf("the refusal is not in the journal: %q", logged.String())
	}
	// no host id (no machine id): the free tier, said
	logged.Reset()
	none := entitlements(file, pub, func() (string, error) { return "", errors.New("no machine id") }, time.Now, &logged, nil)
	if e := none(); e.Has(license.FeatureNENA) || !strings.Contains(logged.String(), "no machine id") {
		t.Errorf("%+v %q", e, logged.String())
	}
}

func TestTheJournalSaysWhenALicenseIsOutsideItsPeriodOrItsSupportHasEnded(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	host := "0123456789abcdef0123456789abcdef"
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	until := now.Add(-24 * time.Hour)
	blob, err := license.SignV2(priv, license.EntitlementsV2{Version: 2, ID: "p", Edition: license.EditionPSAP, HostID: host,
		Features: []license.Feature{license.FeatureCore, license.FeatureNENA}, Limits: license.Limits{Sessions: license.Unlimited},
		IssuedAt: now.Add(-400 * 24 * time.Hour), Perpetual: true, Major: 1, UpdatesUntil: &until})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "license.lic")
	if err := os.WriteFile(file, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	var logged strings.Builder
	get := entitlements(file, pub, func() (string, error) { return host, nil }, func() time.Time { return now }, &logged, nil)
	e := get()
	if !e.Has(license.FeatureNENA) || !e.Unlimited {
		t.Fatalf("a perpetual license after the end of its updates keeps every feature: %+v", e)
	}
	if !strings.Contains(logged.String(), "NOTICE") || !strings.Contains(logged.String(), "support_ended") {
		t.Errorf("the journal does not say the support has ended: %q", logged.String())
	}
}

func TestTheJournalSaysWhenABuildIsNotCoveredByAValidLicense(t *testing.T) {
	oldV, oldD := buildinfo.Version, buildinfo.ReleaseDate
	t.Cleanup(func() { buildinfo.Version, buildinfo.ReleaseDate = oldV, oldD })
	buildinfo.Version, buildinfo.ReleaseDate = "2.0.0", "2026-03-01" // a build of a later major than the license covers
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	host := "0123456789abcdef0123456789abcdef"
	now := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC) // more than 90 days after the build's release
	until := now.Add(300 * 24 * time.Hour)
	blob, err := license.SignV2(priv, license.EntitlementsV2{Version: 2, ID: "p", Edition: license.EditionPSAP, HostID: host,
		Features: []license.Feature{license.FeatureCore, license.FeatureNENA}, Limits: license.Limits{Sessions: license.Unlimited},
		IssuedAt: now.Add(-100 * 24 * time.Hour), Perpetual: true, Major: 1, UpdatesUntil: &until})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "license.lic")
	if err := os.WriteFile(file, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	var logged strings.Builder
	get := entitlements(file, pub, func() (string, error) { return host, nil }, func() time.Time { return now }, &logged, nil)
	if e := get(); e.Has(license.FeatureNENA) || e.MaxSessions != license.FreeSessions {
		t.Errorf("a build the license does not cover gets the free tier: %+v", e)
	}
	got := logged.String()
	if !strings.Contains(got, "build_not_covered") || !strings.Contains(got, "not covered") || strings.Contains(got, "has expired") {
		t.Errorf("the journal must say the build is not covered, not that the license expired: %q", got)
	}
}

func TestTheHelperHonoursAClockLockAndOnlyAnnouncesARollback(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	file := filepath.Join(t.TempDir(), "license.lic")
	blob, _ := license.Sign(priv, license.Entitlements{Version: 1, ID: "l", Edition: license.EditionEnterprise, HostID: "0123456789abcdef0123456789abcdef", MaxSessions: 300,
		Features: []license.Feature{license.FeatureCore, license.FeatureNENA}, IssuedAt: now.Add(-time.Hour), Expires: now.Add(time.Hour)})
	if err := os.WriteFile(file, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	host := func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }
	mode := license.ClockOK
	var logged strings.Builder
	get := entitlements(file, pub, host, func() time.Time { return now }, &logged, func(time.Time) license.ClockReport {
		return license.ClockReport{Mode: mode, Behind: 40 * 24 * time.Hour, GraceEnds: now.Add(24 * time.Hour)}
	})
	if e := get(); !e.Has(license.FeatureNENA) || e.MaxSessions != 300 {
		t.Errorf("a fine clock: %+v", e)
	}
	mode = license.ClockRollback
	logged.Reset()
	if e := get(); !e.Has(license.FeatureNENA) || e.MaxSessions != 300 || !strings.Contains(logged.String(), "NOTICE") || !strings.Contains(logged.String(), "clock") {
		t.Errorf("a rollback in its grace keeps the license and says so: %+v %q", e, logged.String())
	}
	mode = license.ClockLocked
	logged.Reset()
	if e := get(); e.Has(license.FeatureNENA) || e.MaxSessions != license.FreeSessions || !strings.Contains(logged.String(), "free tier") {
		t.Errorf("a lock is the free tier and says so: %+v %q", e, logged.String())
	}
}

func TestAPerpetualLicenseIsNotLockedByTheClock(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	host := "0123456789abcdef0123456789abcdef"
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	file := filepath.Join(t.TempDir(), "license.lic")
	blob, err := license.Sign(priv, license.Entitlements{Version: 1, ID: "l", Edition: license.EditionEnterprise, HostID: host, MaxSessions: 300, Perpetual: true,
		Features: []license.Feature{license.FeatureCore, license.FeatureNENA}, IssuedAt: now.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(blob), 0o644); err != nil { //nolint:gosec // a license is not secret
		t.Fatal(err)
	}
	var logged strings.Builder
	locked := func(time.Time) license.ClockReport {
		return license.ClockReport{Mode: license.ClockLocked, Behind: 40 * 24 * time.Hour}
	}
	get := entitlements(file, pub, func() (string, error) { return host, nil }, func() time.Time { return now }, &logged, locked)
	if e := get(); !e.Has(license.FeatureNENA) || e.MaxSessions != 300 {
		t.Errorf("a perpetual license is not switched off by the clock: %+v", e)
	}
	if strings.Contains(logged.String(), "free tier") || !strings.Contains(logged.String(), "decides no licensed feature") {
		t.Errorf("%q", logged.String())
	}
}

func TestHostnetRevertWithNothingPendingDoesNothingAndSaysSo(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	var out, errb bytes.Buffer
	if code := run([]string{"hostnet-revert", "-root", root, "-state-dir", state}, &out, &errb, nil); code != 0 {
		t.Fatalf("%d %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "nothing pending") {
		t.Errorf("%q", out.String())
	}
}

func TestHostnetRevertThatCannotFinishFailsAndKeepsTheMarker(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	// a marker whose revert needs nmcli, which the test machine does not have: the run fails and the marker stays for the next boot
	if err := os.WriteFile(filepath.Join(state, "pending.json"), []byte(`{"generation":1,"previous_files":{},"previous_record":{"generation":0,"links":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	var out, errb bytes.Buffer
	if code := run([]string{"hostnet-revert", "-root", root, "-state-dir", state}, &out, &errb, nil); code != 1 {
		t.Fatalf("%d %s", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(state, "pending.json")); err != nil {
		t.Errorf("the marker is gone although the revert did not complete: %v", err)
	}
}

func TestHostnetRevertTakesNoOtherArguments(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"hostnet-revert", "x"}, &out, &errb, nil); code != 2 {
		t.Errorf("%d", code)
	}
}

type confirmer struct {
	fake
	tags []string
}

func (c *confirmer) ConfirmNetwork(tag string) error { c.tags = append(c.tags, tag); return nil }

func TestTheRateLimitDoesNotHoldBackTheConfirmationOfTheNetwork(t *testing.T) {
	inner := &confirmer{}
	l := &limiter{inner: inner, file: filepath.Join(t.TempDir(), "last"), min: time.Hour, now: time.Now}
	if err := l.Apply(cfg()); err != nil {
		t.Fatal(err)
	}
	if err := l.ConfirmNetwork("0123456789abcdef"); err != nil || len(inner.tags) != 1 {
		t.Fatalf("%v %v: a confirmation right after an apply is the normal order", err, inner.tags)
	}
	if err := (&limiter{inner: &fake{}}).ConfirmNetwork("0123456789abcdef"); err == nil {
		t.Error("an applier that cannot confirm was taken for one that did")
	}
}

// The helper writes the keyfiles and its own state and talks to NetworkManager and systemd; the unit that reverts at boot is in the image.
func TestThePackagingLetsTheHelperChangeTheHostNetworkAndRevertsAtBoot(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", p)) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	apply := read("packaging/sbc/osbc-apply.service")
	for _, want := range []string{"-/etc/NetworkManager/system-connections", "/var/lib/osbc-hostnet"} {
		if !strings.Contains(apply, want) {
			t.Errorf("osbc-apply.service cannot write %s", want)
		}
	}
	if !strings.Contains(read("packaging/sbc/osbc-tmpfiles.conf"), "\nd /var/lib/osbc-hostnet 0700 root root -\n") {
		t.Error("the state directory of the host network is not made")
	}
	cf, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read("packaging/rpms.list"), "\nsbc NetworkManager\n") {
		t.Error("NetworkManager is not in the set sbc of packaging/rpms.list")
	}
	if !strings.Contains(cf, "osbc-hostnet-boot.service") {
		t.Error("the image lacks osbc-hostnet-boot.service")
	}
}

func TestTheBootUnitRunsBeforeNetworkManagerWithNothingButTheFiles(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "sbc", "osbc-hostnet-boot.service"))
	if err != nil {
		t.Fatal(err)
	}
	unit := "\n" + string(b)
	for _, want := range []string{
		"\nBefore=NetworkManager.service network-pre.target\n", "\nConditionPathExists=/var/lib/osbc-hostnet/pending.json\n",
		"\nExecStart=/usr/sbin/osbc-apply hostnet-revert -boot\n", "\nCapabilityBoundingSet=\n", "\nPrivateNetwork=yes\n", "\nNoNewPrivileges=yes\n",
		"\nSystemCallFilter=@system-service\n", "\nReadWritePaths=-/etc/NetworkManager/system-connections /var/lib/osbc-hostnet\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("osbc-hostnet-boot.service lacks %q", strings.TrimSpace(want))
		}
	}
}

// The password of the session database comes from the one program that reads the pair's key; without a good answer a pair gets none (and cannot be rendered).
func TestTheSessionPasswordIsWhatTheKeyHolderSaysOrNone(t *testing.T) {
	old := askPassword
	t.Cleanup(func() { askPassword = old })
	good := strings.Repeat("0123456789abcdef", 4)
	var asked string
	for name, c := range map[string]struct {
		out  string
		err  error
		want string
	}{
		"good":           {good + "\n", nil, good},
		"no newline":     {good, nil, good},
		"failed":         {"", errors.New("no such user"), ""},
		"short":          {"abc\n", nil, ""},
		"two lines":      {good + "\n" + good + "\n", nil, ""},
		"failed, saying": {good + "\n", errors.New("exit status 1"), ""},
	} {
		askPassword = func() ([]byte, error) { asked = "asked"; return []byte(c.out), c.err }
		var log bytes.Buffer
		got := sessionPassword(&log)
		if asked != "asked" {
			t.Errorf("%s: not asked", name)
		}
		if got != c.want || (c.want == "" && !strings.Contains(log.String(), "session database")) || strings.Contains(log.String(), good) {
			t.Errorf("%s: %q %q", name, got, log.String())
		}
	}
}

func TestThePasswordFileIsReadOnlyWhenItIsARegularFileOfASaneSize(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "pw")
	if err := os.WriteFile(good, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readPasswordFile(good); err != nil || string(b) != "abc\n" {
		t.Fatalf("%q %v", b, err)
	}
	if err := os.Symlink(good, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, bytes.Repeat([]byte("a"), maxPassword+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "link"), big, dir, filepath.Join(dir, "none")} {
		if b, err := readPasswordFile(p); err == nil {
			t.Errorf("%s was read: %q", p, b)
		}
	}
}

// The helper writes the retention drop-in of journald under a read-only /etc (ProtectSystem=strict), into a directory the image makes.
func TestThePackagingLetsTheHelperWriteTheJournalRetention(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", p)) //nolint:gosec // fixed paths of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	unit := read("packaging/sbc/osbc-apply.service")
	// its own directory, never the whole of the drop-ins of journald (Seal=, Storage= and the limits are the image's): a missing directory does not stop
	// the applies that have no logging section
	if !strings.Contains(unit, " -/etc/osbc-journal") {
		t.Error("osbc-apply.service cannot write /etc/osbc-journal (or the entry is not optional)")
	}
	for _, l := range strings.Split(unit, "\n") {
		if strings.HasPrefix(l, "ReadWritePaths=") && strings.Contains(l, "journald.conf.d") {
			t.Errorf("the helper may write the drop-ins of journald: %s", l)
		}
	}
	if !strings.Contains(read("packaging/sbc/osbc-tmpfiles.conf"), "\nd /etc/osbc-journal 0755 root root -\n") {
		t.Error("the directory of the drop-in is not made (the helper's namespace needs it to exist)")
	}
}

type filesFake struct {
	fake
	files []config.Config
}

func (f *filesFake) InstallFiles(c config.Config) error {
	f.files = append(f.files, c)
	return f.err
}

// osbc-upgrade gives the running configuration on the standard input: only the files are written, and no request of the service is looked at.
func TestInstallFilesReadsTheConfigurationFromTheStandardInput(t *testing.T) {
	doc, err := json.Marshal(cfg())
	if err != nil {
		t.Fatal(err)
	}
	do := func(f applyspool.Applier, in string, args ...string) (int, string) {
		old := stdin
		stdin = strings.NewReader(in)
		defer func() { stdin = old }()
		var out, errb bytes.Buffer
		return run(args, &out, &errb, func(string, string, io.Writer) applyspool.Applier { return f }), errb.String()
	}
	f := &filesFake{}
	if code, errs := do(f, string(doc), "install-files", "-root", t.TempDir()); code != 0 || len(f.files) != 1 || len(f.got) != 0 || f.files[0].Trunks[0].Name != "carrier-a" {
		t.Errorf("%d %q %+v", code, errs, f)
	}
	f = &filesFake{fake: fake{err: errors.New("no license for it")}}
	if code, errs := do(f, string(doc), "install-files"); code != 1 || !strings.Contains(errs, "no license for it") {
		t.Errorf("%d %q", code, errs)
	}
	f = &filesFake{}
	if code, _ := do(f, "{", "install-files"); code != 1 || len(f.files) != 0 {
		t.Errorf("a document that is none: %d", code)
	}
	if code, _ := do(f, string(doc), "install-files", "more"); code != 2 {
		t.Errorf("bad usage: %d", code)
	}
}

type loader struct {
	fake
	loads int
}

func (l *loader) Reapply(config.Config) error { l.loads++; return nil }

// A load of the TLS profile and a commit do not keep each other waiting; each has the limit for itself.
func TestALoadAndAnApplyHaveLimitsOfTheirOwn(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	inner := &loader{}
	l := &limiter{inner: inner, file: filepath.Join(t.TempDir(), "last"), min: 10 * time.Second, now: func() time.Time { return now }}
	if err := l.Apply(cfg()); err != nil {
		t.Fatal(err)
	}
	if err := l.Reapply(cfg()); err != nil || inner.loads != 1 {
		t.Errorf("a load just after a commit: %v", err)
	}
	if err := l.Reapply(cfg()); err == nil || inner.loads != 1 {
		t.Error("two loads at once")
	}
	now = now.Add(11 * time.Second)
	if err := l.Reapply(cfg()); err != nil {
		t.Error(err)
	}
	if err := l.Apply(cfg()); err != nil {
		t.Errorf("a commit just after a load: %v", err)
	}
}

type refusingRinging struct {
	fake
	cut int
}

func (r *refusingRinging) ApplyCutting(config.Config) error { r.cut++; return nil }

// A refusal for a ringing 911 call restarted nothing: the person who types the phrase does not have to wait for the limit.
func TestARefusalForARingingCallDoesNotCountAgainstTheLimit(t *testing.T) {
	inner := &refusingRinging{}
	inner.err = &keepcalls.RingingError{Calls: 1}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	l := &limiter{inner: inner, file: filepath.Join(t.TempDir(), "last-apply"), min: 10 * time.Second, now: func() time.Time { return now }}
	var r *keepcalls.RingingError
	if err := l.Apply(cfg()); !errors.As(err, &r) {
		t.Fatal(err)
	}
	if err := l.ApplyCutting(cfg()); err != nil || inner.cut != 1 {
		t.Fatalf("%v %d", err, inner.cut)
	}
	// the forced one restarted the service, and counts
	if err := l.ApplyCutting(cfg()); err == nil {
		t.Error("no limit after a forced apply")
	}
}
