// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

type steps struct {
	checks, restarts int
	checkErr         error
	restartErrs      []error // consumed one per restart
}

func (s *steps) check(context.Context) error {
	s.checks++
	return s.checkErr
}

func (s *steps) restart(context.Context) error {
	s.restarts++
	if len(s.restartErrs) > 0 {
		e := s.restartErrs[0]
		s.restartErrs = s.restartErrs[1:]
		return e
	}
	return nil
}

func newApplier(t *testing.T) (*SystemApplier, *steps, string) {
	t.Helper()
	root := t.TempDir()
	st := &steps{}
	return &SystemApplier{Root: root, Check: st.check, Restart: st.restart}, st, root
}

func installedRoutes(t *testing.T, root string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "etc/kamailio/routes.cfg")) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTheFirstApplyInstallsChecksAndRestarts(t *testing.T) {
	a, st, root := newApplier(t)
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if st.checks != 1 || st.restarts != 1 || !strings.Contains(installedRoutes(t, root), "203.0.113.5:5060") {
		t.Errorf("%d checks, %d restarts", st.checks, st.restarts)
	}
}

func TestAnUnchangedConfigurationIsNotRestarted(t *testing.T) {
	a, st, _ := newApplier(t)
	_ = a.Apply(cfg(5060))
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if st.restarts != 1 || st.checks != 1 {
		t.Errorf("a second apply of the same configuration restarted the service: %d checks, %d restarts", st.checks, st.restarts)
	}
}

func TestAConfigurationTheCheckRefusesIsTakenBackOut(t *testing.T) {
	a, st, root := newApplier(t)
	_ = a.Apply(cfg(5060))
	before := installedRoutes(t, root)
	st.checkErr = errors.New("kamailio -c: syntax error")
	err := a.Apply(cfg(5099))
	if err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("%v", err)
	}
	if installedRoutes(t, root) != before {
		t.Error("the files of the refused configuration stayed")
	}
	if st.restarts != 1 {
		t.Errorf("the service was restarted for a configuration its check refused: %d", st.restarts)
	}
}

func TestAFailedRestartPutsTheOldFilesBackAndRestartsAgain(t *testing.T) {
	a, st, root := newApplier(t)
	_ = a.Apply(cfg(5060))
	before := installedRoutes(t, root)
	st.restartErrs = []error{errors.New("the unit did not start")}
	err := a.Apply(cfg(5099))
	if err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("%v", err)
	}
	if installedRoutes(t, root) != before {
		t.Error("the new files stayed after the restart failed")
	}
	if st.restarts != 3 { // the first apply, the failed one, and the one that brings the old configuration back
		t.Errorf("%d restarts", st.restarts)
	}
}

func TestAConfigurationThatNeedsALicenseIsRefusedBeforeAnythingIsInstalled(t *testing.T) {
	a, st, root := newApplier(t)
	c := cfg(5060)
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	if err := a.Apply(c); err == nil || !strings.Contains(err.Error(), "license") {
		t.Fatalf("%v", err)
	}
	if got, _ := deploy.Installed(root); len(got) != 0 || st.checks != 0 {
		t.Errorf("something was installed or checked: %v %d", got, st.checks)
	}
	a.Entitlements = func() license.Entitlements { return nenaEntitlements() }
	if err := a.Apply(c); err != nil {
		t.Errorf("with the feature: %v", err)
	}
}

func TestTheDefaultCommandsAreFixedArgumentListsNotShellStrings(t *testing.T) {
	a := NewSystemApplier("/")
	if a.Check == nil || a.Restart == nil || a.Root != "/" {
		t.Fatalf("%+v", a)
	}
	if got := strings.Join(checkCommand("/"), " "); got != "/usr/sbin/kamailio -c -f /etc/kamailio/kamailio.cfg" {
		t.Errorf("%q", got)
	}
	if got := strings.Join(restartCommand, " "); got != "/usr/bin/systemctl restart kamailio" {
		t.Errorf("%q", got)
	}
	// a root with shell syntax in it stays one argument
	if got := checkCommand("/tmp/x; rm -rf /"); len(got) != 4 || !strings.HasPrefix(got[3], "/tmp/x; rm -rf /") {
		t.Errorf("%v", got)
	}
}

func TestACommandThatFailsReportsItsOutputBoundedAndWithoutAShell(t *testing.T) {
	err := run(context.Background(), []string{"sh", "-c", "echo oops-from-the-command >&2; exit 3"})
	if err == nil || !strings.Contains(err.Error(), "oops-from-the-command") {
		t.Fatalf("%v", err)
	}
	long := run(context.Background(), []string{"sh", "-c", "head -c 100000 /dev/zero | tr '\\0' x >&2; exit 1"})
	if long == nil || len(long.Error()) > 4096 {
		t.Errorf("%d bytes of error text", len(long.Error()))
	}
	if err := run(context.Background(), []string{"/nonexistent/binary"}); err == nil {
		t.Error("a missing program was not an error")
	}
	if err := run(context.Background(), nil); err == nil {
		t.Error("an empty command was run")
	}
}

func TestAFailedFirstCommitPutsTheDistributionsFilesBackEvenThoughTheSetWasIncomplete(t *testing.T) {
	root := t.TempDir()
	for p, c := range map[string]string{"etc/kamailio/kamailio.cfg": "package default\n", "etc/sysconfig/kamailio": "SHM_MEMORY=64\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil { //nolint:gosec // like a distribution's /etc
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(c), 0o644); err != nil { //nolint:gosec // like a distribution's files
			t.Fatal(err)
		}
	}
	a := NewSystemApplier(root)
	a.Check = func(context.Context) error { return errors.New("syntax error") }
	a.Restart = func(context.Context) error { return nil }
	if err := a.Apply(cfg(5060)); err == nil {
		t.Fatal("a refused configuration was applied")
	}
	b, err := os.ReadFile(filepath.Join(root, "etc/kamailio/kamailio.cfg")) //nolint:gosec // test path
	if err != nil || string(b) != "package default\n" {
		t.Errorf("the package's kamailio.cfg: %q %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "etc/kamailio/routes.cfg")); err == nil {
		t.Error("a file of the refused configuration is still installed")
	}
}

func TestCommandOutputOfBothStreamsIsCollectedWithoutARace(t *testing.T) {
	err := run(context.Background(), []string{"/bin/sh", "-c", "i=0; while [ $i -lt 300 ]; do echo out$i; echo err$i >&2; i=$((i+1)); done; exit 3"})
	if err == nil || len(err.Error()) > maxOutput+200 {
		t.Errorf("%v", err)
	}
}
