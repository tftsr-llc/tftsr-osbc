// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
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
	if got := strings.Join(checkCommand("/", config.CheckMemoryMB), " "); got != "/usr/sbin/kamailio -M 144 -c -f /etc/kamailio/kamailio.cfg" {
		t.Errorf("%q", got)
	}
	if got := strings.Join(restartCommand, " "); got != "/usr/bin/systemctl restart kamailio" {
		t.Errorf("%q", got)
	}
	// a root with shell syntax in it stays one argument
	if got := checkCommand("/tmp/x; rm -rf /", 144); len(got) != 6 || !strings.HasPrefix(got[5], "/tmp/x; rm -rf /") {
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

// The media relay reads its interfaces when it starts, so a change of media address restarts it, before Kamailio (which probes the relay
// as it starts); a change that leaves the relay's file alone restarts Kamailio only.
func TestAChangeOfMediaAddressRestartsTheRelayBeforeKamailio(t *testing.T) {
	a, st, root := newApplier(t)
	var order []string
	a.Restart = func(ctx context.Context) error { order = append(order, "kamailio"); return st.restart(ctx) }
	a.RestartMedia = func(context.Context) error { order = append(order, "rtpengine"); return nil }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(order, ","); got != "rtpengine,kamailio" {
		t.Fatalf("first apply restarted %s", got)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "etc/rtpengine/rtpengine.conf")); !strings.Contains(string(b), "\ninterface = 127.0.0.1\n") { //nolint:gosec // test path
		t.Errorf("the relay's configuration is not installed:\n%s", b)
	}
	order = nil
	if err := a.Apply(cfg(5099)); err != nil { // a trunk port only
		t.Fatal(err)
	}
	if got := strings.Join(order, ","); got != "kamailio" {
		t.Errorf("a change that leaves the relay's file alone restarted %s", got)
	}
	order = nil
	c := cfg(5099)
	c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "192.0.2.77"}
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(order, ","); got != "rtpengine,kamailio" {
		t.Errorf("a new media address restarted %s", got)
	}
}

// The signalling service waits for the calls that are being set up before it stops, and they need the relay: a change of the relay's file restarts the two as one.
func TestAChangeOfTheRelayRestartsTheTwoTogether(t *testing.T) {
	a, st, root := newApplier(t)
	var order []string
	var fail []error
	a.Restart = func(ctx context.Context) error { order = append(order, "kamailio"); return st.restart(ctx) }
	a.RestartMedia = func(context.Context) error { order = append(order, "rtpengine"); return nil }
	a.RestartBoth = func(context.Context) error {
		order = append(order, "both")
		if len(fail) == 0 {
			return nil
		}
		err := fail[0]
		fail = fail[1:]
		return err
	}
	apply := func(want string, c config.Config, wantErr string) {
		t.Helper()
		order = nil
		if err := a.Apply(c); (err != nil) != (wantErr != "") || err != nil && !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("%v", err)
		}
		if got := strings.Join(order, ","); got != want {
			t.Errorf("restarted %s, want %s", got, want)
		}
	}
	apply("both", cfg(5060), "")
	apply("kamailio", cfg(5099), "")
	before, _ := os.ReadFile(filepath.Join(root, "etc/rtpengine/rtpengine.conf")) //nolint:gosec // test path
	c := cfg(5099)
	c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "192.0.2.77"}
	fail = []error{errors.New("bad interface")}
	apply("both,both", c, "bad interface")
	if after, _ := os.ReadFile(filepath.Join(root, "etc/rtpengine/rtpengine.conf")); string(after) != string(before) { //nolint:gosec // test path
		t.Error("the relay's file was not put back")
	}
	apply("both", c, "")
	a.MediaDown = func(context.Context) bool { return true } // no call to wait for that has its audio: the relay on its own, as it may well not start
	c.Trunks[0].Port = 5061
	apply("rtpengine,kamailio", c, "")
}

// systemd stops in the reverse of the order in which it starts, and systemctl asks for the units one after the other.
func TestTheSignallingServiceStopsBeforeTheRelay(t *testing.T) {
	if got := strings.Join(restartBothCommand, " "); got != "/usr/bin/systemctl start osbc-relay-restart.service" {
		t.Errorf("%s", got)
	}
	unit := func(name string) string {
		b, err := os.ReadFile("../../packaging/sbc/" + name) //nolint:gosec // a path of this repository
		if err != nil {
			t.Fatal(err)
		}
		return regexp.MustCompile(`(?m)^#.*\n`).ReplaceAllString(string(b), "")
	}
	if !strings.Contains(unit("osbc-relay-restart.service"), `
ExecStart=-/usr/bin/systemctl stop kamailio.service
ExecStart=-/usr/bin/systemctl restart --no-block rtpengine.service
ExecStopPost=/usr/bin/systemctl start --no-block kamailio.service
`) {
		t.Error("the unit does not stop the signalling service first, or does not start it in any case")
	}
	// the time of a relay that hangs is not time without signalling: 911 needs no relay to be answered
	for _, f := range []string{"osbc-hardening.conf", "osbc-boot-kamailio.conf"} {
		if strings.Contains(unit(f), "rtpengine") {
			t.Errorf("%s ties the signalling service to the unit of the relay", f)
		}
	}
	if stop, own := unitSeconds(t, "../../packaging/sbc/osbc-relay-restart.service", "TimeoutStartSec"), unitSeconds(t, "../../packaging/sbc/osbc-hardening.conf", "TimeoutStopSec"); stop <= own {
		t.Errorf("the unit gives the signalling service %s to stop, which may need %s", stop, own)
	}
}

// The unit only asks for the starts: an apply is over when both services are up, and has failed when one of them is not.
func TestAnApplyWaitsForBothServices(t *testing.T) {
	want := []string{"/usr/bin/systemctl start osbc-relay-restart.service", "/usr/bin/systemctl start kamailio rtpengine"}
	for _, bad := range []int{-1, 0, 1} {
		var got []string
		err := restartBoth(t.Context(), func(_ context.Context, argv []string) error {
			got = append(got, strings.Join(argv, " "))
			if len(got)-1 == bad {
				return errors.New("failed")
			}
			return nil
		})
		if (err != nil) != (bad >= 0) || !slices.Equal(got, want) {
			t.Errorf("%d: %v, %v", bad, got, err)
		}
	}
}

// A relay that hangs at its stop is killed well before the time the signalling service's calls are given up, and not before the step that frees the kernel's table may end.
func TestARelayThatHangsIsKilledSoon(t *testing.T) {
	if got := unitSeconds(t, "../../packaging/sbc/osbc-boot-rtpengine.conf", "TimeoutStopSec"); got < 20*time.Second || got > 30*time.Second {
		t.Errorf("TimeoutStopSec=%s", got)
	}
}

func TestARelayThatDoesNotRestartTakesTheNewFilesBackOut(t *testing.T) {
	a, _, root := newApplier(t)
	a.RestartMedia = func(context.Context) error { return nil }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(root, "etc/rtpengine/rtpengine.conf")) //nolint:gosec // test path
	calls := 0
	a.RestartMedia = func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New("bad interface")
		}
		return nil
	}
	c := cfg(5060)
	c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "192.0.2.77"}
	err := a.Apply(c)
	if err == nil || !strings.Contains(err.Error(), "bad interface") {
		t.Fatalf("%v", err)
	}
	after, _ := os.ReadFile(filepath.Join(root, "etc/rtpengine/rtpengine.conf")) //nolint:gosec // test path
	if string(after) != string(before) {
		t.Error("the new relay configuration stayed after the relay failed to start")
	}
	if calls != 2 {
		t.Errorf("the relay was restarted %d times, want 2 (the failure, then back on the old file)", calls)
	}
}

func TestTheDefaultRelayRestartIsAFixedArgumentList(t *testing.T) {
	if got := strings.Join(restartMediaCommand, " "); got != "/usr/bin/systemctl restart rtpengine" {
		t.Errorf("%s", got)
	}
}

// Kamailio starts against the relay, so a relay that is down when it is changed back up (an earlier apply left it down) is restarted although
// its file did not change.
func TestARelayFoundDownIsRestartedEvenIfItsFileIsUnchanged(t *testing.T) {
	a, st, _ := newApplier(t)
	var order []string
	down := false
	a.Restart = func(ctx context.Context) error { order = append(order, "kamailio"); return st.restart(ctx) }
	a.RestartMedia = func(context.Context) error { order = append(order, "rtpengine"); return nil }
	a.MediaDown = func(context.Context) bool { return down }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	order, down = nil, true
	if err := a.Apply(cfg(5099)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(order, ","); got != "rtpengine,kamailio" {
		t.Errorf("a relay found down was not restarted: %s", got)
	}
	order, down = nil, false
	if err := a.Apply(cfg(5100)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(order, ","); got != "kamailio" {
		t.Errorf("a relay that runs was restarted: %s", got)
	}
}

// The relay starts on the new file, Kamailio does not: everything goes back, and both are restarted on the old files, relay first.
func TestKamailioFailingAfterTheRelayStartedRestartsBothOnTheOldFiles(t *testing.T) {
	a, st, root := newApplier(t)
	var order []string
	a.Restart = func(ctx context.Context) error { order = append(order, "kamailio"); return st.restart(ctx) }
	a.RestartMedia = func(context.Context) error { order = append(order, "rtpengine"); return nil }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(root, "etc/rtpengine/rtpengine.conf")) //nolint:gosec // test path
	order = nil
	st.restartErrs = []error{errors.New("kamailio would not start")}
	c := cfg(5060)
	c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "192.0.2.77"}
	if err := a.Apply(c); err == nil {
		t.Fatal("want an error")
	}
	if got := strings.Join(order, ","); got != "rtpengine,kamailio,rtpengine,kamailio" {
		t.Errorf("restarts: %s", got)
	}
	if after, _ := os.ReadFile(filepath.Join(root, "etc/rtpengine/rtpengine.conf")); string(after) != string(before) { //nolint:gosec // test path
		t.Error("the relay's file was not put back")
	}
}

// Kamailio fails on the new files and the relay will not start on the old one: Kamailio must still be tried again on its old files.
func TestARelayThatWillNotComeBackDoesNotKeepKamailioDown(t *testing.T) {
	a, st, _ := newApplier(t)
	a.RestartMedia = func(context.Context) error { return nil }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	media := 0
	a.RestartMedia = func(context.Context) error {
		media++
		if media == 2 {
			return errors.New("cannot bind")
		}
		return nil
	}
	st.restartErrs = []error{errors.New("kamailio would not start")}
	before := st.restarts
	c := cfg(5060)
	c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "192.0.2.77"}
	err := a.Apply(c)
	if err == nil || !strings.Contains(err.Error(), "cannot bind") || !strings.Contains(err.Error(), "kamailio would not start") {
		t.Fatalf("%v", err)
	}
	if media != 2 || st.restarts-before != 2 {
		t.Errorf("relay restarts %d (want 2); kamailio restarts %d (want 2: the failure, and again on the old files)", media, st.restarts-before)
	}
}

// A relay that will not start on the new file, and Kamailio never restarted: the old files go back and Kamailio is left alone.
func TestAFailedRelayLeavesKamailioRunning(t *testing.T) {
	a, st, _ := newApplier(t)
	a.RestartMedia = func(context.Context) error { return nil }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	a.RestartMedia = func(context.Context) error { return errors.New("bad interface") }
	before := st.restarts
	c := cfg(5060)
	c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "192.0.2.77"}
	if err := a.Apply(c); err == nil {
		t.Fatal("want an error")
	}
	if st.restarts != before {
		t.Errorf("kamailio was restarted %d times although it never ran on the new files", st.restarts-before)
	}
}

// An identical configuration applied while the relay is down changes no file, and still brings the relay up.
func TestAnIdenticalApplyBringsUpARelayThatIsDown(t *testing.T) {
	a, _, _ := newApplier(t)
	restarted, down := 0, false
	a.RestartMedia = func(context.Context) error { restarted++; return nil }
	a.MediaDown = func(context.Context) bool { return down }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	restarted, down = 0, true
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if restarted != 1 {
		t.Errorf("the relay was restarted %d times, want 1", restarted)
	}
}

// A relay that is down and will not start does not stop an unrelated change (a trunk) from going in.
func TestABrokenRelayDoesNotBlockAnUnrelatedChange(t *testing.T) {
	a, st, root := newApplier(t)
	a.RestartMedia = func(context.Context) error { return nil }
	a.MediaDown = func(context.Context) bool { return true }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	a.RestartMedia = func(context.Context) error { return errors.New("port range in use") }
	before := st.restarts
	if err := a.Apply(cfg(5099)); err != nil {
		t.Fatalf("a trunk change was refused because the relay is down: %v", err)
	}
	if st.restarts != before+1 || !strings.Contains(installedRoutes(t, root), "203.0.113.5:5099") {
		t.Error("the change did not go in")
	}
}

// With no local relay (a remote one) there is no relay file, so nothing is restarted for it.
func TestARemoteRelayIsNeverRestarted(t *testing.T) {
	a, _, root := newApplier(t)
	a.RestartMedia = func(context.Context) error { t.Error("the relay was restarted"); return nil }
	a.MediaDown = func(context.Context) bool { return true }
	c := cfg(5060)
	c.RTPEngine.Socket = "udp:media.example.com:22222"
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/rtpengine/rtpengine.conf")); err == nil {
		t.Error("a relay file was installed for a remote relay")
	}
}

// An identical apply with a remote relay never asks about, or restarts, the relay.
func TestAnIdenticalApplyWithARemoteRelayDoesNotTouchTheRelay(t *testing.T) {
	a, _, _ := newApplier(t)
	a.RestartMedia = func(context.Context) error { t.Error("the relay was restarted"); return nil }
	a.MediaDown = func(context.Context) bool { t.Error("the relay was asked about"); return true }
	c := cfg(5060)
	c.RTPEngine.Socket = "udp:media.example.com:22222"
	for i := 0; i < 2; i++ {
		if err := a.Apply(c); err != nil {
			t.Fatal(err)
		}
	}
}

// A relay brought up because it was down (its file unchanged) is not restarted a second time when Kamailio then fails.
func TestARelayBroughtUpIsNotRestartedAgainInTheRollback(t *testing.T) {
	a, st, _ := newApplier(t)
	media, down := 0, false
	a.RestartMedia = func(context.Context) error { media++; return nil }
	a.MediaDown = func(context.Context) bool { return down }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	media, down = 0, true
	st.restartErrs = []error{errors.New("kamailio would not start")}
	if err := a.Apply(cfg(5099)); err == nil {
		t.Fatal("want an error")
	}
	if media != 1 {
		t.Errorf("the relay was restarted %d times, want 1", media)
	}
}

// What the host knows (a kept revocation list) reaches the rendering: the TLS profile names the list only then, and a change of it restarts the service.
func TestAKeptRevocationListIsNamedInTheTLSProfileAndItsArrivalRestarts(t *testing.T) {
	a, st, root := newApplier(t)
	writeTLSPair(t, root, "server.crt", "server.key")
	c := cfg(5060)
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
	c.TLSContexts = []config.TLSContext{
		{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key"},
		{Name: "carrier", CAFile: "/etc/osbc/tls/carrier-ca.pem", CRLURLs: []string{"http://crl.example.net/ca.crl"}},
	}
	c.Trunks = append(c.Trunks, config.Trunk{Name: "tlspbx", Host: "tls.example.com", Port: 5071, Transport: "tls", TLSContext: "carrier"})
	kept := false
	a.Runtime = func(config.Config) render.Runtime { return render.Runtime{CRLKept: map[string]bool{"carrier": kept}} }
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	tlsCfg := func() string {
		b, err := os.ReadFile(filepath.Join(root, "etc/kamailio/tls.cfg")) //nolint:gosec // test path
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if strings.Contains(tlsCfg(), "crl =") {
		t.Fatal("a list is named with none kept")
	}
	restarts := st.restarts
	kept = true
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tlsCfg(), "crl = /var/lib/osbc-crl/carrier.pem") || st.restarts != restarts+1 {
		t.Errorf("%d restarts, %s", st.restarts-restarts, tlsCfg())
	}
}

// A change of the TLS profile alone (a revocation list that arrives or ends) is read by the running service on a reload: a restart would drop every call.
func TestAChangeOfTheTLSProfileAloneIsALoadAndNotARestart(t *testing.T) {
	a, st, root := newApplier(t)
	writeTLSPair(t, root, "server.crt", "server.key")
	reloads, reloadErrs := 0, []error{}
	a.Reload = func(context.Context) error {
		reloads++
		if len(reloadErrs) > 0 {
			e := reloadErrs[0]
			reloadErrs = reloadErrs[1:]
			return e
		}
		return nil
	}
	c := cfg(5060)
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
	c.TLSContexts = []config.TLSContext{
		{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key"},
		{Name: "carrier", CAFile: "/etc/osbc/tls/carrier-ca.pem", CRLURLs: []string{"http://crl.example.net/ca.crl"}},
	}
	c.Trunks = append(c.Trunks, config.Trunk{Name: "tlspbx", Host: "tls.example.com", Port: 5071, Transport: "tls", TLSContext: "carrier"})
	kept := false
	a.Runtime = func(config.Config) render.Runtime { return render.Runtime{CRLKept: map[string]bool{"carrier": kept}} }
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	restarts := st.restarts
	kept = true
	if err := a.Reapply(c); err != nil {
		t.Fatal(err)
	}
	if st.restarts != restarts || reloads != 1 {
		t.Errorf("%d restarts, %d reloads", st.restarts-restarts, reloads)
	}
	// a load that fails puts the profile back and loads it again; nothing is restarted
	b, _ := os.ReadFile(filepath.Join(root, "etc/kamailio/tls.cfg")) //nolint:gosec // test path
	kept, reloadErrs = false, []error{errors.New("the service refused the profile")}
	if err := a.Reapply(c); err == nil {
		t.Error("a refused load was reported as done")
	}
	after, _ := os.ReadFile(filepath.Join(root, "etc/kamailio/tls.cfg")) //nolint:gosec // test path
	if string(after) != string(b) || st.restarts != restarts || reloads != 3 {
		t.Errorf("%d restarts, %d reloads, profile put back: %v", st.restarts-restarts, reloads, string(after) == string(b))
	}
	// an operator's change of the profile alone is a restart (a peer that was just made untrusted must not stay connected on the old context)
	kept = false // (the failed load left the profile as it was: with the list named)
	if err := a.Apply(c); err != nil || st.restarts != restarts+1 || reloads != 3 {
		t.Errorf("%v %d restarts %d reloads", err, st.restarts-restarts, reloads)
	}
	restarts++
	// the file is right, but nothing proves that the service read it (the helper may have ended between the two): it is loaded again
	reloads = 0
	if err := a.Reapply(c); err != nil || reloads != 1 {
		t.Errorf("a profile that is in place: %v, %d loads", err, reloads)
	}
	// whatever else would be rendered differently waits for a commit: nobody asked for a restart
	routes := installedRoutes(t, root)
	kept, reloads = true, 0
	c.Trunks[0].Port = 5099
	a.RestartMedia = func(context.Context) error { t.Error("the relay was restarted"); return nil }
	a.MediaDown = func(context.Context) bool { return true }
	if err := a.Reapply(c); err != nil || st.restarts != restarts || reloads != 1 || installedRoutes(t, root) != routes {
		t.Errorf("%v %d restarts %d loads", err, st.restarts-restarts, reloads)
	}
	// a profile that differs by more than its lists is a change, and a change is a commit
	other := c
	other.TLSContexts = slices.Clone(c.TLSContexts)
	for i := range other.TLSContexts {
		other.TLSContexts[i].CAFile = "/etc/osbc/tls/another-ca.pem"
	}
	if err := a.Reapply(other); err == nil || reloads != 1 {
		t.Errorf("another CA: %v, %d loads", err, reloads)
	}
	// a profile that the check refuses never reaches the service, and the one before is back
	b, _ = os.ReadFile(filepath.Join(root, "etc/kamailio/tls.cfg")) //nolint:gosec // test path
	kept = false
	a.Check = func(context.Context) error { return errors.New("bad profile") }
	if err := a.Reapply(c); err == nil || reloads != 1 {
		t.Errorf("%v %d loads", err, reloads)
	}
	if after, _ = os.ReadFile(filepath.Join(root, "etc/kamailio/tls.cfg")); string(after) != string(b) { //nolint:gosec // test path
		t.Error("the refused profile stayed")
	}
}

func TestWithNoProfileOrNoWayToLoadItNothingIsRestartedInstead(t *testing.T) {
	a, st, _ := newApplier(t)
	c := cfg(5060)
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if err := a.Reapply(c); err == nil {
		t.Error("an applier that cannot load the profile said it did")
	}
	a.Reload = func(context.Context) error { t.Error("a load without a profile"); return nil }
	if err := a.Reapply(c); err == nil || st.restarts != 1 {
		t.Errorf("%v, %d restarts", err, st.restarts)
	}
}

func TestTheHostIsToldWhatWasRenderedOnlyWhenTheConfigurationWentLive(t *testing.T) {
	a, st, _ := newApplier(t)
	var told []map[string]bool
	a.Runtime = func(config.Config) render.Runtime { return render.Runtime{CRLKept: map[string]bool{"x": true}} }
	a.AfterApply = func(_ config.Config, rt render.Runtime) { told = append(told, rt.CRLKept) }
	if err := a.Apply(cfg(5060)); err != nil || len(told) != 1 || !told[0]["x"] {
		t.Fatalf("%v %v", err, told)
	}
	st.checkErr = errors.New("kamailio -c failed")
	if err := a.Apply(cfg(5061)); err == nil || len(told) != 1 {
		t.Errorf("a configuration that did not go live was reported: %v %v", err, told)
	}
}

// `reload` fails where the unit cannot reload or does not run; `reload-or-restart` would restart the first and start the second.
func TestTheDefaultReloadNeverRestartsOrStartsTheService(t *testing.T) {
	if got := strings.Join(reloadCommand, " "); got != "/usr/bin/systemctl reload kamailio" {
		t.Errorf("%s", got)
	}
	if NewSystemApplier("/").Reload == nil {
		t.Error("no reload")
	}
}

// A rebooted SBC must have its signalling and its media relay (found on the lab pair: both were disabled, so a node that restarted had neither until a later
// apply): once a configuration is installed, the units are enabled, kamailio always and rtpengine when its relay is this host's own.
func TestAnAppliedConfigurationEnablesTheServicesForTheNextBoot(t *testing.T) {
	a, _, _ := newApplier(t)
	var enabled []string
	a.Enable = func(_ context.Context, unit string) error { enabled = append(enabled, unit); return nil }
	a.RestartMedia = func(context.Context) error { return nil }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(enabled, ","); got != "kamailio,rtpengine" {
		t.Fatalf("enabled %q", got)
	}
	// the same configuration again: enable is idempotent and is made sure of, so a node whose first enable failed gets it with the next apply
	enabled = nil
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(enabled, ","); got != "kamailio,rtpengine" {
		t.Errorf("an identical apply enabled %q", got)
	}
}

func TestARelayOnAnotherHostIsNotEnabledHere(t *testing.T) {
	a, _, _ := newApplier(t)
	var enabled []string
	a.Enable = func(_ context.Context, unit string) error { enabled = append(enabled, unit); return nil }
	a.RestartMedia = func(context.Context) error { return nil }
	c := cfg(5060)
	c.RTPEngine.Socket = "udp:media.example.com:22222"
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(enabled, ","); got != "kamailio" {
		t.Errorf("enabled %q", got)
	}
}

func TestNothingIsEnabledWhenTheConfigurationDoesNotApply(t *testing.T) {
	a, st, _ := newApplier(t)
	var enabled []string
	a.Enable = func(_ context.Context, unit string) error { enabled = append(enabled, unit); return nil }
	st.checkErr = errors.New("syntax error")
	if err := a.Apply(cfg(5060)); err == nil {
		t.Fatal("applied")
	}
	if len(enabled) != 0 {
		t.Errorf("enabled %q for a configuration that was refused", enabled)
	}
}

// A unit that will not enable does not undo a configuration that is live: it is logged, and the next apply tries again.
func TestAFailedEnableDoesNotFailTheApply(t *testing.T) {
	a, _, _ := newApplier(t)
	a.Enable = func(context.Context, string) error { return errors.New("no bus") }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
}

func TestTheEnableOfTheServicesIsAFixedArgumentList(t *testing.T) {
	if got := strings.Join(enableCommand("kamailio"), " "); got != "/usr/bin/systemctl enable kamailio" {
		t.Errorf("%s", got)
	}
	if got := strings.Join(enableCommand("rtpengine"), " "); got != "/usr/bin/systemctl enable rtpengine" {
		t.Errorf("%s", got)
	}
}

// The HA service is enabled by the applier alone (the image does not): the commands are the ones that make the link, and the disable removes it.
func TestTheHAServiceCommandsEnableAndDisableTheUnit(t *testing.T) {
	for cmd, want := range map[*[]string]string{
		&haEnableCommand:   "/usr/bin/systemctl enable --now osbc-ha.service",
		&haDisableCommands: "/usr/bin/systemctl disable --now osbc-ha.service",
	} {
		if got := strings.Join(*cmd, " "); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

// A relay that moved to another host is not started at boot here any more: the local one stays installed, but is no longer enabled.
func TestARelayThatMovedToAnotherHostIsDisabledHere(t *testing.T) {
	a, _, _ := newApplier(t)
	var disabled []string
	a.Enable = func(context.Context, string) error { return nil }
	a.Disable = func(_ context.Context, unit string) error { disabled = append(disabled, unit); return nil }
	a.RestartMedia = func(context.Context) error { return nil }
	if err := a.Apply(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	if len(disabled) != 0 {
		t.Fatalf("a local relay was disabled: %q", disabled)
	}
	c := cfg(5060)
	c.RTPEngine.Socket = "udp:media.example.com:22222"
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(disabled, ","); got != "rtpengine" {
		t.Errorf("disabled %q", got)
	}
}

func TestTheDisableOfTheRelayIsAFixedArgumentList(t *testing.T) {
	if got := strings.Join(disableCommand("rtpengine"), " "); got != "/usr/bin/systemctl disable rtpengine" {
		t.Errorf("%s", got)
	}
}

// A load of the TLS profile and the files of an upgrade wait for each other, on an SBC that is no node of a pair too.
func TestALoadAndTheFilesOfAnUpgradeWaitForTheLock(t *testing.T) {
	a, _, root := newApplier(t)
	writeTLSPair(t, root, "server.crt", "server.key")
	a.Reload = func(context.Context) error { return nil }
	c := cfg(5060)
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
	c.TLSContexts = []config.TLSContext{{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key"}}
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(config.Config) error{"load": a.Reapply, "install": a.InstallFiles} {
		unlock, err := deploy.LockPair(root, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- f(c) }()
		select {
		case err := <-done:
			t.Errorf("%s did not wait for the lock: %v", name, err)
			unlock()
			continue
		case <-time.After(300 * time.Millisecond):
		}
		unlock()
		if err := <-done; err != nil {
			t.Errorf("%s after the lock was free: %v", name, err)
		}
	}
}
