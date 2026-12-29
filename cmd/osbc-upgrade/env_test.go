// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

type rig struct {
	t      *testing.T
	log    []string
	outs   map[string]string // the answer of a command, by its first words
	errs   map[string]error
	cfg    string
	stage  string
	root   string
	stdin  []byte
	now    time.Time
	out    strings.Builder
	rpcErr error
	calls  int
	// settingUp is how many calls more are listed and in no count
	settingUp int
	partial   map[string]string
	// what systemd counts: the automatic restarts so far, and how often a service that cannot stay up is started again
	restarts map[string]int
	looping  map[string]time.Duration
}

func newEnvRig(t *testing.T) *rig {
	t.Helper()
	d := t.TempDir()
	r := &rig{t: t, outs: map[string]string{}, errs: map[string]error{}, cfg: filepath.Join(d, "config"), stage: filepath.Join(d, "state"), root: filepath.Join(d, "root"), now: time.Unix(1_800_000_000, 0)}
	for _, p := range []string{r.cfg, r.stage, r.root} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for f, body := range map[string]string{
		"usr/share/osbc/units-enabled":                 "# a comment\nosbc-new.service\nosbc-once.service\nosbc-tick.timer\nosbc-look.path\nosbc-port.socket\nosbc-masked.timer\nchronyd.service\n",
		"usr/lib/systemd/system/osbc-new.service":      "[Service]\nType=notify\n",
		"usr/lib/systemd/system/osbc-api.service":      "[Service]\n",
		"usr/lib/systemd/system/osbc-firewall.service": "[Service]\nType=oneshot\n",
		"usr/lib/systemd/system/osbc-lost.service":     "[Service]\n",
		"usr/lib/systemd/system/osbc-once.service":     "[Service]\nType=oneshot\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(r.root, f)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.root, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(r.root, "etc/systemd/system"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(r.root, "etc/systemd/system/osbc-masked.timer")); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("ab", 32)
	if err := os.WriteFile(filepath.Join(r.cfg, "state.json"), []byte(`{"format":1,"running":"`+digest+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.cfg, "cfg-"+digest+".json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) env(dropCalls bool) upgrade.Env { return newEnv(r.options(dropCalls)) }

func (r *rig) options(dropCalls bool) options {
	return options{
		Root: r.root, StageRoot: r.stage, ConfigDir: r.cfg, DrainWait: time.Minute, DropCalls: dropCalls,
		Leftovers: func() relay.Leftovers { return relay.Leftovers{} },
		RunInput: func(name string, input []byte, args ...string) ([]byte, error) {
			r.stdin = input
			return r.run(name, args...)
		},
		Run: func(name string, args ...string) ([]byte, error) { return r.run(name, args...) },
		RPC: func(method string, args ...any) ([]any, error) {
			if r.rpcErr != nil {
				return nil, r.rpcErr
			}
			if method == "stats.get_statistics" {
				return []any{"dialog:active_dialogs = " + strconv.Itoa(r.calls), "dialog:early_dialogs = 0"}, nil
			}
			if method == "dlg.briefing" {
				var out []any
				for i := range r.calls + r.settingUp {
					out = append(out, binrpc.Struct{{Name: "h_entry", Value: int64(1)}, {Name: "h_id", Value: int64(i + 1)}, {Name: "call-id", Value: "c" + strconv.Itoa(i)}})
				}
				return out, nil
			}
			return []any{"ok"}, nil
		},
		Now:   func() time.Time { return r.now },
		Sleep: func(d time.Duration) { r.now = r.now.Add(d) },
		Out:   &r.out,
	}
}

func (r *rig) run(name string, args ...string) ([]byte, error) {
	c := name + " " + strings.Join(args, " ")
	r.log = append(r.log, c)
	for k, err := range r.errs {
		if err != nil && strings.HasPrefix(c, k) {
			for p, o := range r.partial { // what it said before it failed
				if strings.HasPrefix(c, p) {
					return []byte(o), err
				}
			}
			return nil, err
		}
	}
	for k, o := range r.outs {
		if strings.HasPrefix(c, k) {
			return []byte(o), nil
		}
	}
	if strings.HasPrefix(c, "systemctl show -p Id -p NRestarts ") {
		var sb strings.Builder
		for _, u := range args[5:] {
			n := r.restarts[u]
			if by := r.looping[u]; by > 0 { // the count goes up with the time
				n += int(r.now.Sub(time.Unix(1_800_000_000, 0)) / by)
			}
			sb.WriteString("NRestarts=" + strconv.Itoa(n) + "\nId=" + u + "\n\n")
		}
		return []byte(sb.String()), nil
	}
	return nil, nil
}

const listing = `osbc-api.service loaded active running OSBC API
osbc-ha.service loaded active running HA
osbc-msrp-setup.service loaded active exited MSRP setup
osbc-apply.service loaded active exited Apply
osbc-maint.service loaded active exited Maint
evil;rm.service loaded active running x
osbc-../x.service loaded active running y
kamailio.service loaded active running Kamailio
`

func (r *rig) idx(prefix string) int {
	for i, c := range r.log {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func TestTheConfigurationIsRenderedWithTheNewReleaseFromItsOwnBytesAndCheckedBeforeAnyRestart(t *testing.T) {
	r := newEnvRig(t)
	if err := r.env(false).Check(); err != nil {
		t.Fatal(err)
	}
	render, check := r.idx("osbc-apply install-files -root "+r.root), r.idx("kamailio -M 144 -c -f "+filepath.Join(r.root, "etc/kamailio/kamailio.cfg"))
	if render < 0 || check < render || string(r.stdin) != "{}" {
		t.Errorf("%v stdin %q", r.log, r.stdin)
	}
	for _, c := range r.log { // the renderer is never given a path in the folder of the service user
		if strings.Contains(c, r.cfg) {
			t.Errorf("a path of the store was given to a program: %s", c)
		}
	}
	if r.idx("systemctl restart") >= 0 {
		t.Error("a check restarted something")
	}
	r = newEnvRig(t)
	r.errs["osbc-apply"] = errors.New("the new release refuses the configuration")
	if err := r.env(false).Check(); err == nil || r.idx("kamailio") >= 0 {
		t.Errorf("%v %v", err, r.log)
	}
	r = newEnvRig(t)
	r.errs["kamailio"] = errors.New("syntax")
	if err := r.env(false).Check(); err == nil || errors.Is(err, config.ErrTooLarge) {
		t.Errorf("a configuration that kamailio refuses: %v", err)
	}
	r = newEnvRig(t)
	r.errs["kamailio -M 144"] = errors.New("exit status 1")
	if err := r.env(false).Check(); !errors.Is(err, config.ErrTooLarge) || r.idx("systemctl restart") >= 0 {
		t.Errorf("a configuration that is only too large: %v %v", err, r.log)
	}
	r = newEnvRig(t)
	_ = os.Remove(filepath.Join(r.cfg, "state.json"))
	if err := r.env(false).Check(); err == nil || len(r.log) != 0 {
		t.Errorf("no running configuration: %v %v", err, r.log)
	}
}

func TestOnlyTheServicesOfTheSBCAreRestartedAndKamailioInACommandOfItsOwnLast(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units"] = listing
	if err := r.env(false).Restart(upgrade.Services{}); err != nil {
		t.Fatal(err)
	}
	var restarts [][]string
	for _, c := range r.log {
		if strings.HasPrefix(c, "systemctl restart") {
			restarts = append(restarts, strings.Fields(c)[2:])
		}
	}
	want := [][]string{{"osbc-api.service", "osbc-ha.service", "osbc-msrp-setup.service", "rtpengine.service"}, {"kamailio.service"}}
	if len(restarts) != 4 || strings.Join(restarts[0], " ") != strings.Join(want[0], " ") || strings.Join(restarts[1], " ") != "kamailio.service" {
		t.Errorf("restarted %v, want %v", restarts, want)
	}
	r = newEnvRig(t)
	r.errs["systemctl restart"] = errors.New("failed")
	r.outs["systemctl list-units"] = listing
	if err := r.env(false).Restart(upgrade.Services{}); err == nil {
		t.Error("a restart that failed was taken")
	}
	r = newEnvRig(t)
	r.errs["systemctl list-units"] = errors.New("no systemd")
	if err := r.env(false).Restart(upgrade.Services{}); err == nil || r.idx("systemctl restart") >= 0 {
		t.Errorf("services that cannot be listed: %v", err)
	}
}

// The signalling service waits for the calls that are being set up, which need the relay.
func TestTheRelayIsRestartedTogetherWithTheSignallingService(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units"] = listing
	r.outs["systemctl show osbc-relay-restart.service -p LoadState"] = "LoadState=loaded\n"
	if err := r.env(false).Restart(upgrade.Services{}); err != nil {
		t.Fatal(err)
	}
	a, b := r.idx("systemctl restart osbc-api.service osbc-ha.service osbc-msrp-setup.service"), r.idx("systemctl start osbc-relay-restart.service")
	if c := r.idx("systemctl start kamailio.service rtpengine.service"); a < 0 || b < a || c < b || strings.Contains(r.log[a], "rtpengine") {
		t.Errorf("%v", r.log)
	}
	r = newEnvRig(t)
	r.outs["systemctl show osbc-relay-restart.service -p LoadState"] = "LoadState=loaded\n"
	r.errs["systemctl start kamailio.service rtpengine.service"] = errors.New("failed")
	if err := r.env(false).Restart(upgrade.Services{}); err == nil {
		t.Error("a restart that failed was taken")
	}
}

// The way back may lead to a release that has no such unit: it is asked for, and not taken for there.
func TestAReleaseWithoutTheUnitOfBothRestartsThemOneByOne(t *testing.T) {
	for _, says := range []string{"LoadState=not-found\n", "LoadState=masked\n", ""} {
		r := newEnvRig(t)
		r.outs["systemctl list-units"] = listing
		r.outs["systemctl show osbc-relay-restart.service -p LoadState"] = says
		if err := r.env(false).Restart(upgrade.Services{}); err != nil {
			t.Fatal(err)
		}
		ask, media, sig := r.idx("systemctl show osbc-relay-restart.service -p LoadState"), r.idx("systemctl restart osbc-api.service osbc-ha.service osbc-msrp-setup.service rtpengine.service"), r.idx("systemctl restart kamailio.service")
		if ask < 0 || media < ask || sig < media || r.idx("systemctl start osbc-relay-restart.service") >= 0 {
			t.Errorf("%q: %v", says, r.log)
		}
	}
}

func TestHealthIsTheServicesThatWereRestartedUpAndTheControlSocketAnswering(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units"] = listing
	e := r.env(false)
	if err := e.Restart(upgrade.Services{}); err != nil {
		t.Fatal(err)
	}
	if err := e.Health(); err != nil {
		t.Fatalf("%v %v", err, r.log)
	}
	if r.idx("systemctl is-active --quiet osbc-api.service osbc-ha.service osbc-msrp-setup.service rtpengine.service kamailio.service") < 0 {
		t.Errorf("%v", r.log)
	}
	// a service that failed before the upgrade is not one of those: the list is of the units that were active
	for _, c := range r.log {
		if strings.Contains(c, "--state=failed") {
			t.Error("the failed services were listed: one that was failed before would roll back a good upgrade")
		}
	}
	// without a restart in this run it is the two main services
	r = newEnvRig(t)
	if err := r.env(false).Health(); err != nil || r.idx("systemctl is-active --quiet kamailio.service rtpengine.service") < 0 {
		t.Errorf("%v %v", err, r.log)
	}
	r = newEnvRig(t)
	r.errs["systemctl is-active"] = errors.New("inactive")
	start := r.now
	if err := r.env(false).Health(); err == nil || !r.now.After(start) {
		t.Errorf("a service that is down was healthy, or not waited for: %v", err)
	}
	r = newEnvRig(t)
	r.rpcErr = errors.New("no control socket")
	if err := r.env(false).Health(); err == nil {
		t.Error("a control socket that does not answer was healthy")
	}
}

// An operator may have quiesced the node on purpose: the upgrade would end by lifting that.
func TestANodeThatWasQuiescedOnPurposeIsNotUpgraded(t *testing.T) {
	r := newEnvRig(t)
	if err := os.MkdirAll(filepath.Join(r.root, "etc/kamailio/dbtext"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := deploy.SetMaintenance(r.root, 480); err != nil {
		t.Fatal(err)
	}
	if err := r.env(false).Quiesce(); err == nil {
		t.Error("a node quiesced on purpose was taken")
	}
}

func TestCallsAreWaitedForAndOnlyDroppedWhenTheOperatorSaidSo(t *testing.T) {
	r := newEnvRig(t)
	r.calls = 2
	if err := r.env(false).Drain(); err == nil {
		t.Error("calls that did not end were dropped without being told to")
	}
	r = newEnvRig(t)
	r.calls = 2
	if err := r.env(true).Drain(); err != nil || !strings.Contains(r.out.String(), "upgrade-dropping-calls") {
		t.Errorf("%v %q", err, r.out.String())
	}
	r = newEnvRig(t)
	r.rpcErr = errors.New("no socket")
	if err := r.env(true).Drain(); err == nil {
		t.Error("an unknown number of calls was taken for none, even with -drop-calls")
	}
	r = newEnvRig(t)
	if err := r.env(false).Drain(); err != nil {
		t.Errorf("no calls: %v", err)
	}
	r = newEnvRig(t)
	r.settingUp = 1 // sent to a trunk, no answer yet: in no count of the service
	if err := r.env(false).Drain(); err == nil {
		t.Error("a call that was being set up was dropped without being told to")
	}
}

func TestTheConfigurationIsSavedAndPutBackThenRenderedByTheOldRelease(t *testing.T) {
	r := newEnvRig(t)
	e := r.env(false)
	if err := e.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.cfg, "extra.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.RestoreConfig(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.cfg, "extra.json")); err == nil {
		t.Error("a file added since the save was kept")
	}
	if r.idx("osbc-apply install-files -root") < 0 {
		t.Errorf("the restored configuration was not rendered again: %v", r.log)
	}
	r = newEnvRig(t)
	if err := r.env(false).RestoreConfig(); err == nil || r.idx("osbc-apply") >= 0 {
		t.Errorf("a configuration that was never saved was restored: %v", err)
	}
}

func TestEveryEventIsOneCleanLineWithEveryValueQuoted(t *testing.T) {
	r := newEnvRig(t)
	r.env(false).Audit("upgrade-refused", "reason=mount", "error=bad\nosbc-upgrade: upgrade-done version=9.9.9 \x1b[31m")
	out := r.out.String()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 1 || strings.ContainsRune(out, 0x1b) || !strings.HasPrefix(lines[0], `osbc-upgrade: upgrade-refused reason="mount" error="`) || !strings.HasSuffix(lines[0], `"`) {
		t.Errorf("%q", out)
	}
	if strings.Count(lines[0], `error="`) != 1 || strings.Contains(lines[0], "\n") {
		t.Errorf("a value made a pair or a line of its own: %q", lines[0])
	}
}

// The file the management service looks at is made and taken away, each as often as it is asked.
func TestTheConfigurationIsFrozenByAFile(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var/lib"), 0o755); err != nil { //nolint:gosec // as on a host
		t.Fatal(err)
	}
	env := newEnv(options{Root: root, Out: io.Discard})
	p := filepath.Join(root, freeze.File)
	for _, on := range []bool{true, true, false, false, true} {
		if err := env.Freeze(on); err != nil {
			t.Fatal(err)
		}
		if freeze.FileThere(p) != on {
			t.Errorf("asked %v", on)
		}
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm()&0o022 != 0 {
		t.Errorf("%v %v", fi, err)
	}
	if err := newEnv(options{Root: filepath.Join(root, "none"), Out: io.Discard}).Freeze(true); err == nil {
		t.Error("a file that cannot be made is an error")
	}
}

// Stopped while it waits for the calls, the upgrade ends in the ordinary way (the node is resumed), also when it was told to end the calls that are left.
func TestTheWaitForTheCallsCanBeStopped(t *testing.T) {
	for _, drop := range []bool{false, true} {
		r := newEnvRig(t)
		r.calls = 3
		env := newEnv(options{Root: r.root, StageRoot: r.stage, ConfigDir: r.cfg, DrainWait: time.Hour, DropCalls: drop, Run: r.run, Leftovers: func() relay.Leftovers { return relay.Leftovers{} }, Now: func() time.Time { return r.now }, Out: &r.out,
			RPC: func(string, ...any) ([]any, error) {
				return []any{"dialog:active_dialogs = 3", "dialog:early_dialogs = 0"}, nil
			},
			Sleep: func(d time.Duration) {
				r.now = r.now.Add(d)
				if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
				time.Sleep(50 * time.Millisecond)
			}})
		if err := env.Drain(); err == nil || !strings.Contains(err.Error(), "stopped") {
			t.Errorf("drop %v: %v", drop, err)
		}
	}
}

func TestAStopDuringTheLastLookAtTheCallsCounts(t *testing.T) {
	r := newEnvRig(t)
	env := newEnv(options{Root: r.root, StageRoot: r.stage, ConfigDir: r.cfg, DrainWait: time.Hour, Run: r.run, Leftovers: func() relay.Leftovers { return relay.Leftovers{} }, Now: func() time.Time { return r.now }, Out: &r.out, Sleep: func(time.Duration) {},
		RPC: func(method string, _ ...any) ([]any, error) {
			if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
			if method == "dlg.briefing" {
				return nil, nil
			}
			return []any{"dialog:active_dialogs = 0", "dialog:early_dialogs = 0"}, nil
		}})
	if err := env.Drain(); !errors.Is(err, errStopped) {
		t.Errorf("%v", err)
	}
}

// The reader of the output is gone (the helper of the web interface was stopped): a write fails, and the program goes on. It is run as a program of its own,
// because only a write to the real standard output kills one.
func TestAnUpgradeGoesOnWithNobodyToReadItsOutput(t *testing.T) {
	if os.Getenv("OSBC_TEST_PIPE") != "" {
		goOnAlone()
		for range 3 {
			_, _ = os.Stdout.WriteString("a line\n")
			time.Sleep(50 * time.Millisecond)
		}
		if err := os.WriteFile(os.Getenv("OSBC_TEST_PIPE"), nil, 0o600); err != nil { //nolint:gosec // the name is from this test
			t.Fatal(err)
		}
		return
	}
	done := filepath.Join(t.TempDir(), "done")
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAnUpgradeGoesOnWithNobodyToReadItsOutput$") //nolint:gosec // this test itself
	cmd.Env, cmd.Stdout = append(os.Environ(), "OSBC_TEST_PIPE="+done), wr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_, _ = rd.Close(), wr.Close()
	_ = cmd.Wait() // the test program itself fails to print its result
	if _, err := os.Stat(done); err != nil {
		t.Error("it did not get past the write")
	}
}

// The units of another release count only when systemd reads them, and what the release brings new runs without a reboot.
func TestTheUnitsOfTheNewReleaseAreReadAndStarted(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units"] = listing
	if err := r.env(false).Restart(upgrade.Services{}); err != nil {
		t.Fatal(err)
	}
	last := r.idx("systemctl restart kamailio.service")
	for _, c := range []string{"systemctl restart osbc-tick.timer", "systemctl restart osbc-look.path", "systemctl start osbc-new.service", "systemctl start osbc-port.socket"} {
		if r.idx(c) < last || last < 0 {
			t.Errorf("%s: %v", c, r.log)
		}
	}
	for _, c := range r.log {
		if strings.Contains(c, "osbc-once") || strings.Contains(c, "osbc-masked") {
			t.Errorf("started: %s", c)
		}
	}
	r = newEnvRig(t)
	r.errs["systemctl daemon-reload"] = errors.New("failed")
	if err := r.env(false).Settle(); err == nil {
		t.Error("units that were not read again were taken")
	}
	// a helper that does not start is said, keeps no other from starting, and decides nothing: it may have been broken before, and the way back must not fail for it
	r = newEnvRig(t)
	r.errs["systemctl start osbc-new"] = errors.New("failed")
	r.errs["systemctl restart osbc-tick"] = errors.New("failed")
	r.errs["systemctl is-failed --quiet osbc-port"] = errors.New("not failed")
	e := r.env(false)
	if err := e.Restart(upgrade.Services{}); err != nil || r.idx("systemctl restart osbc-look.path") < 0 || r.idx("systemctl start osbc-port.socket") < 0 {
		t.Errorf("%v %v", err, r.log)
	}
	if err := e.Health(); err != nil {
		t.Error(err)
	}
	for _, want := range []string{`units-not-started units="osbc-new.service"`, `units-not-started units="osbc-tick.timer"`, `units-failed units="osbc-new.service"`} {
		if !strings.Contains(r.out.String(), want) {
			t.Errorf("not said: %s in %s", want, r.out.String())
		}
	}
	if strings.Contains(r.out.String(), `units-failed units="osbc-port.socket"`) {
		t.Error("one that runs is said to have failed")
	}
	r = newEnvRig(t)
	if err := r.env(false).Settle(); err != nil || r.idx("osbc-settle") < 0 || r.idx("systemctl daemon-reload") < r.idx("osbc-settle") {
		t.Errorf("%v %v", err, r.log)
	}
	r.errs["osbc-settle"] = errors.New("failed")
	if err := r.env(false).Settle(); err == nil {
		t.Error("a host that is not settled was taken")
	}
	r.partial = map[string]string{"osbc-settle": "something else\nthe system is not closed: \"allowgroups\"\x1b[2J\n"}
	if err := r.env(false).Settle(); err == nil || !strings.Contains(err.Error(), `not closed: "allowgroups"`) || strings.ContainsAny(err.Error(), "\n\x1b") {
		t.Errorf("the operator does not see the reason: %v", err)
	}
}

// A unit of the other release that runs without its file cannot be restarted: it is stopped, and the restart of the rest does not name it.
func TestAUnitThatOnlyTheOtherReleaseHasIsStoppedAndNotRestarted(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units --type=service,"] = "osbc-upgrade-web.service not-found activating start osbc-upgrade-web.service\nosbc-old.service not-found active running osbc-old.service\nosbc-old.timer not-found active waiting osbc-old.timer\nosbc-api.service loaded active running The API\n"
	r.outs["systemctl list-units --type=service "] = "osbc-api.service loaded active running The API\nosbc-old.service not-found active running osbc-old.service\n"
	r.errs["systemctl stop"] = errors.New("it hangs") // said, and the node still comes back
	if err := r.env(false).Restart(upgrade.Services{}); err != nil {
		t.Fatal(err)
	}
	if a, b := r.idx("systemctl stop osbc-old.service osbc-old.timer"), r.idx("systemctl restart osbc-api.service rtpengine.service"); a < 0 || b < a {
		t.Errorf("%v", r.log)
	}
	for _, c := range r.log {
		if strings.HasPrefix(c, "systemctl stop") && strings.Contains(c, "osbc-upgrade-web") {
			t.Error("the service this program runs in is stopped")
		}
	}
	if !strings.Contains(r.out.String(), "units-not-stopped") {
		t.Error("a unit that did not stop is not said")
	}
}

// The standby lists the calls of the active node, which last as long as people call: waiting for them would refuse every upgrade of a pair that is in use.
func TestTheStandbyDoesNotWaitForTheCallsOfItsPeer(t *testing.T) {
	for role, waits := range map[string]bool{"standby": false, "active": true, "": true} {
		r := newEnvRig(t)
		r.calls = 53
		pair, status := filepath.Join(r.root, maint.PairFile), filepath.Join(r.root, "run/osbc-ha/status.json")
		for _, d := range []string{filepath.Dir(pair), filepath.Dir(status)} {
			if err := os.MkdirAll(d, 0o755); err != nil { //nolint:gosec // a test tree
				t.Fatal(err)
			}
		}
		if role != "" {
			doc := `{"time":"` + r.now.UTC().Format(time.RFC3339Nano) + `","conditions":[],"role":"` + role + `","term":3}`
			for p, b := range map[string]string{pair: "{}", status: doc} {
				if err := os.WriteFile(p, []byte(b), 0o644); err != nil { //nolint:gosec // like the service's
					t.Fatal(err)
				}
			}
		}
		o := r.options(false)
		o.HAOwner = func() (int, error) { return os.Geteuid(), nil }
		start := r.now
		err := newEnv(o).Drain()
		if waited := r.now.After(start); waited != waits || (err != nil) != waits {
			t.Errorf("%q: waited %v, %v", role, waited, err)
		}
		if said := strings.Contains(r.out.String(), "calls-of-the-peer"); said == waits {
			t.Errorf("%q: %s", role, r.out.String())
		}
	}
}

// A service that ends as soon as it is started is "active" for a moment at every new try: one look can find it so.
func TestAServiceThatKeepsRestartingIsNotHealthy(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units"] = listing
	r.looping = map[string]time.Duration{"osbc-api.service": 6 * time.Second}
	e := r.env(false)
	if err := e.Restart(upgrade.Services{}); err != nil {
		t.Fatal(err)
	}
	if err := e.Health(); err == nil || !strings.Contains(err.Error(), "again and again") {
		t.Errorf("a service that keeps restarting was healthy: %v", err)
	}
	// up, but only for a look: health has to hold for a time
	r = newEnvRig(t)
	start := r.now
	if err := r.env(false).Health(); err != nil || r.now.Sub(start) < healthHolds {
		t.Errorf("healthy after %s: %v", r.now.Sub(start), err)
	}
	r = newEnvRig(t)
	r.errs["systemctl show -p Id -p NRestarts"] = errors.New("no systemd")
	if err := r.env(false).Health(); err == nil {
		t.Error("a count that cannot be read was taken for none")
	}
}

// One that could not stay up before the restart decides nothing (it would keep the upgrade from every release, and then the way back from the calls); the services
// that carry and manage the calls always decide.
func TestAHelperThatRestartedByItselfBeforeDecidesNothingAndIsSaid(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units"] = listing
	r.restarts = map[string]int{"osbc-msrp-setup.service": 40}
	r.looping = map[string]time.Duration{"osbc-msrp-setup.service": 6 * time.Second}
	r.errs["systemctl restart osbc-msrp-setup.service"] = errors.New("it is broken")
	e := r.env(false)
	if err := e.Restart(upgrade.Services{}); err != nil {
		t.Fatal(err)
	}
	if r.idx("systemctl restart osbc-api.service osbc-ha.service rtpengine.service") < 0 || r.idx("systemctl restart osbc-msrp-setup.service") < 0 {
		t.Errorf("it is not restarted alone: %v", r.log)
	}
	if err := e.Health(); err != nil {
		t.Errorf("a helper that was broken before decided: %v", err)
	}
	if !strings.Contains(r.out.String(), `units-failed units="osbc-msrp-setup.service"`) {
		t.Errorf("not said: %s", r.out.String())
	}
	r = newEnvRig(t)
	r.outs["systemctl list-units"] = listing
	r.restarts = map[string]int{"osbc-api.service": 40}
	r.looping = map[string]time.Duration{"osbc-api.service": 6 * time.Second}
	e = r.env(false)
	if err := e.Restart(upgrade.Services{}); err != nil {
		t.Fatal(err)
	}
	if err := e.Health(); err == nil {
		t.Error("the management service cannot stay up and the release was kept")
	}
}

func TestDamagedIsAFileOfThePackagesThatIsNotWhatItWasMadeAs(t *testing.T) {
	r := newEnvRig(t)
	conf := filepath.Join(r.root, "emptied.conf")
	if err := os.WriteFile(conf, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("exit status 1")
	for name, c := range map[string]struct {
		out  string
		err  error
		want bool
	}{
		"clean":              {"", nil, false},
		"settled, set up":    {".....UG..    /etc/kamailio\nS.5....T.  c /etc/kamailio/kamailio.cfg\nmissing   c /etc/kamailio/tls.cfg\n", fail, false},
		"emptied":            {"S.5......    /usr/sbin/osbc-api\n", fail, true},
		"gone":               {"missing     /usr/sbin/osbc-api\n", fail, true},
		"an emptied setting": {"S.5......  c " + conf + "\n", fail, true},
		"not installed":      {"package osbc is not installed\n", fail, true},
		"two at once":        {"", nil, true},
	} {
		r := newEnvRig(t)
		r.partial = map[string]string{"rpm -V osbc kamailio ": c.out}
		r.errs["rpm -V osbc kamailio "] = c.err
		var all []string
		for _, p := range upgrade.Packages {
			all = append(all, p+" 1.0.0-1")
		}
		if name == "two at once" { // the new one is recorded and the old one not yet taken off
			all = append(all, "osbc 1.1.0-1")
		}
		r.outs["rpm -q "] = strings.Join(all, "\n") + "\n"
		if got, err := r.env(false).Damaged(upgrade.Packages); err != nil || got != c.want {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	r.errs["rpm -V osbc kamailio "] = fail // it failed and said nothing
	if _, err := r.env(false).Damaged(upgrade.Packages); err == nil {
		t.Error("a check that failed without a word was taken for an answer")
	}
}

// The libraries are looked at when the caller names them, and one that is not there counts.
func TestDamagedLooksAtThePackagesItIsGiven(t *testing.T) {
	r := newEnvRig(t)
	names := append(slices.Clone(upgrade.Packages), "spandsp")
	r.outs["rpm -q "] = strings.Join(names, "\n") + "\n"
	if got, err := r.env(false).Damaged(names); err != nil || got {
		t.Errorf("%v %v", got, err)
	}
	for _, c := range []string{"rpm -q --qf %{NAME}\\n " + strings.Join(names, " "), "rpm -V " + strings.Join(names, " ")} {
		if r.idx(c) < 0 {
			t.Errorf("not asked %q: %v", c, r.log)
		}
	}
	r.outs["rpm -q "] = strings.Join(upgrade.Packages, "\n") + "\n"
	if got, err := r.env(false).Damaged(names); err != nil || !got {
		t.Errorf("a library that is not there: %v %v", got, err)
	}
}

func TestTheRescueIsACopyOfThisProgramWithAUnitOfItsOwn(t *testing.T) {
	r := newEnvRig(t)
	for _, d := range []string{"usr/libexec", "etc/systemd/system"} {
		if err := os.MkdirAll(filepath.Join(r.root, d), 0o755); err != nil { //nolint:gosec // a test tree
			t.Fatal(err)
		}
	}
	e := r.env(false)
	if err := e.Rescue(true); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(self) //nolint:gosec // this test
	if err != nil {
		t.Fatal(err)
	}
	prog, unit, link := filepath.Join(r.root, rescueProgram), filepath.Join(r.root, rescueUnit), filepath.Join(r.root, rescueLink)
	got, err := os.ReadFile(prog) //nolint:gosec // a test tree
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("the copy is not this program: %v", err)
	}
	if fi, err := os.Stat(prog); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("%v %v", fi, err)
	}
	b, err := os.ReadFile(link) //nolint:gosec // a test tree
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"ExecStart=/" + rescueProgram + " repair\n", "ConditionPathExists=/var/lib/osbc-upgrade/upgrade.journal\n", "Before=kamailio.service rtpengine.service osbc-api.service osbc-ha.service osbc-upgrade-recover.service\n"} {
		if !strings.Contains(string(b), w) {
			t.Errorf("the unit lacks %q", w)
		}
	}
	if err := e.Rescue(true); err != nil {
		t.Errorf("a second time: %v", err)
	}
	if err := e.Rescue(false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{prog, unit, link} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is left", p)
		}
	}
	if err := e.Rescue(false); err != nil {
		t.Errorf("nothing to take away: %v", err)
	}
}

func TestReinstallTakesTheEmptiedSettingsAwayFirst(t *testing.T) {
	r := newEnvRig(t)
	conf, kept := filepath.Join(r.root, "emptied.conf"), filepath.Join(r.root, "mine.conf")
	for p, b := range map[string]string{conf: "", kept: "mine"} {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.partial = map[string]string{"rpm -V osbc": "S.5......  c " + conf + "\nS.5......  c " + kept + "\n"}
	r.errs["rpm -V osbc"] = errors.New("exit status 2")
	if err := r.env(false).Reinstall([]string{"/x/osbc-1.0.0-1.x86_64.rpm"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(conf); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the package manager keeps a setting that is there, and it is empty")
	}
	if _, err := os.Lstat(kept); err != nil {
		t.Error("a setting of the operator was taken away")
	}
	if r.idx("env SYSTEMD_OFFLINE=1 rpm -U --force --nosignature /x/osbc-1.0.0-1.x86_64.rpm") < 0 {
		t.Errorf("%v", r.log)
	}
}

// What is taken away is put back by the packages that are installed again, and only by those: a library has no settings, and reinstalling one must not cost
// the settings of the others.
func TestReinstallLeavesTheSettingsOfPackagesItDoesNotInstall(t *testing.T) {
	r := newEnvRig(t)
	conf := filepath.Join(r.root, "emptied.conf")
	if err := os.WriteFile(conf, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.partial = map[string]string{"rpm -V": "S.5......  c " + conf + "\n"}
	r.errs["rpm -V"] = errors.New("exit status 2")
	if err := r.env(false).Reinstall([]string{"/x/spandsp-0.0.6-13.el9.x86_64.rpm", "/x/libtiff-4.4.0-18.el9.x86_64.rpm"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(conf); err != nil {
		t.Error("a setting of a package that is not installed again was taken away")
	}
	if r.idx("env SYSTEMD_OFFLINE=1 rpm -U --force --nosignature /x/spandsp") < 0 {
		t.Errorf("%v", r.log)
	}
}

func TestRunningSaysWhatDecidesAndWhatOnlyHelps(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units"] = listing
	r.restarts = map[string]int{"osbc-msrp-setup.service": 3, "osbc-api.service": 3}
	got, err := r.env(false).Running()
	if err != nil || strings.Join(got.Units, " ") != "osbc-api.service osbc-ha.service" || strings.Join(got.Helpers, " ") != "osbc-msrp-setup.service" {
		t.Errorf("%+v %v", got, err)
	}
	r.errs["systemctl list-units"] = errors.New("no systemd")
	if _, err := r.env(false).Running(); err == nil {
		t.Error("services that cannot be listed")
	}
}

// The new release's firewall did not load and its management service ended for good: neither is active when the way back begins, and both have to run after it.
func TestWhatRanBeforeIsRestartedAlsoWhenItIsDownNow(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units"] = "osbc-new.service loaded active running New\n"
	e := r.env(false)
	was := upgrade.Services{Units: []string{"osbc-api.service", "osbc-firewall.service", "osbc-gone.service", "../evil.service"}, Helpers: []string{"osbc-lost.service"}}
	if err := e.Restart(was); err != nil {
		t.Fatal(err)
	}
	first := "systemctl restart osbc-api.service osbc-firewall.service rtpengine.service"
	if a, b := r.idx("systemctl reset-failed osbc-api.service osbc-firewall.service"), r.idx(first); a < 0 || b < a {
		t.Errorf("%v", r.log)
	}
	for _, c := range []string{"systemctl restart osbc-lost.service", "systemctl restart osbc-new.service"} { // one that started since only helps
		if r.idx(c) < 0 {
			t.Errorf("%s: %v", c, r.log)
		}
	}
	if err := e.Health(); err != nil || r.idx("systemctl is-active --quiet osbc-api.service osbc-firewall.service rtpengine.service kamailio.service") < 0 {
		t.Errorf("%v %v", err, r.log)
	}
}

// While files are damaged and could not be repaired the services of the calls do not start: the rules of the firewall may be among what is damaged.
func TestTheCallServicesStayDownWhileARepairFailed(t *testing.T) {
	r := newEnvRig(t)
	if err := os.MkdirAll(filepath.Join(r.root, "usr/libexec"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(r.root, "run"), 0o755); err != nil { //nolint:gosec // a test tree
		t.Fatal(err)
	}
	e := r.env(false)
	if err := e.Rescue(true); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"kamailio", "rtpengine"} {
		b, err := os.ReadFile(filepath.Join(r.root, "etc/systemd/system", u+".service.d/osbc-upgrade-rescue.conf")) //nolint:gosec // a test tree
		if err != nil || !strings.Contains(string(b), "ExecCondition=/usr/bin/test ! -e /"+damagedMark+"\n") {
			t.Errorf("%s: %q %v", u, b, err)
		}
	}
	mark := filepath.Join(r.root, damagedMark)
	markDamaged(r.root)
	if _, err := os.Stat(mark); err != nil {
		t.Fatal(err)
	}
	if err := e.Settle(); err != nil { // the packages are whole again
		t.Fatal(err)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Error("the services cannot start after the recovery")
	}
	if err := e.Rescue(false); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(r.root, "etc/systemd/system/*.service.d/*")); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
}

// The restart of an upgrade starts the services on the installed files: what an earlier apply left on other ones is over.
func TestTheRestartOfAnUpgradeClearsWhatWasLeft(t *testing.T) {
	r := newEnvRig(t)
	if err := keepcalls.MarkStale(r.root, true); err != nil {
		t.Fatal(err)
	}
	if err := r.env(false).Restart(upgrade.Services{}); err != nil {
		t.Fatal(err)
	}
	if is, _ := keepcalls.Stale(r.root); is {
		t.Error("the note stays")
	}
}
