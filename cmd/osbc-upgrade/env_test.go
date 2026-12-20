// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

type rig struct {
	t      *testing.T
	log    []string
	outs   map[string]string // the answer of a command, by its first words
	errs   map[string]error
	cfg    string
	stage  string
	now    time.Time
	out    strings.Builder
	rpcErr error
	calls  int
}

func newEnvRig(t *testing.T) *rig {
	t.Helper()
	d := t.TempDir()
	r := &rig{t: t, outs: map[string]string{}, errs: map[string]error{}, cfg: filepath.Join(d, "config"), stage: filepath.Join(d, "state"), now: time.Unix(1_800_000_000, 0)}
	for _, p := range []string{r.cfg, r.stage} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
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

func (r *rig) env(dropCalls bool) upgrade.Env {
	return newEnv(options{
		Root: "/", StageRoot: r.stage, ConfigDir: r.cfg, DrainWait: time.Minute, DropCalls: dropCalls,
		Run: func(name string, args ...string) ([]byte, error) {
			c := name + " " + strings.Join(args, " ")
			r.log = append(r.log, c)
			for k, err := range r.errs {
				if strings.HasPrefix(c, k) {
					return nil, err
				}
			}
			for k, o := range r.outs {
				if strings.HasPrefix(c, k) {
					return []byte(o), nil
				}
			}
			return nil, nil
		},
		RPC: func(method string, args ...any) ([]any, error) {
			if r.rpcErr != nil {
				return nil, r.rpcErr
			}
			if method == "stats.get_statistics" {
				return []any{"dialog:active_dialogs = " + strconv.Itoa(r.calls), "dialog:early_dialogs = 0"}, nil
			}
			return []any{"ok"}, nil
		},
		Now:   func() time.Time { return r.now },
		Sleep: func(d time.Duration) { r.now = r.now.Add(d) },
		Out:   &r.out,
	})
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

func TestTheConfigurationIsRenderedWithTheNewReleaseAndCheckedBeforeAnyRestart(t *testing.T) {
	r := newEnvRig(t)
	if err := r.env(false).Check(); err != nil {
		t.Fatal(err)
	}
	render, check := r.idx("osbc-render -config"), r.idx("kamailio -M 32 -c -f /etc/kamailio/kamailio.cfg")
	if render < 0 || check < render || !strings.Contains(r.log[render], filepath.Join(r.cfg, "cfg-"+strings.Repeat("ab", 32)+".json")) || !strings.Contains(r.log[render], "-root /") {
		t.Errorf("%v", r.log)
	}
	if r.idx("systemctl restart") >= 0 {
		t.Error("a check restarted something")
	}
	r = newEnvRig(t)
	r.errs["osbc-render"] = errors.New("the new release refuses the configuration")
	if err := r.env(false).Check(); err == nil || r.idx("kamailio") >= 0 {
		t.Errorf("%v %v", err, r.log)
	}
	r = newEnvRig(t)
	r.errs["kamailio"] = errors.New("syntax")
	if err := r.env(false).Check(); err == nil {
		t.Error("a configuration that kamailio refuses was taken")
	}
	r = newEnvRig(t)
	_ = os.Remove(filepath.Join(r.cfg, "state.json"))
	if err := r.env(false).Check(); err == nil || len(r.log) != 0 {
		t.Errorf("no running configuration: %v %v", err, r.log)
	}
}

func TestOnlyTheServicesOfTheSBCAreRestartedAndKamailioLast(t *testing.T) {
	r := newEnvRig(t)
	r.outs["systemctl list-units"] = listing
	if err := r.env(false).Restart(); err != nil {
		t.Fatal(err)
	}
	i := r.idx("systemctl restart")
	if i < 0 {
		t.Fatalf("%v", r.log)
	}
	args := strings.Fields(r.log[i])[2:]
	want := []string{"osbc-api.service", "osbc-ha.service", "osbc-msrp-setup.service", "rtpengine.service", "kamailio.service"}
	if strings.Join(args, " ") != strings.Join(want, " ") {
		t.Errorf("restarted %v, want %v", args, want)
	}
	r = newEnvRig(t)
	r.errs["systemctl restart"] = errors.New("failed")
	r.outs["systemctl list-units"] = listing
	if err := r.env(false).Restart(); err == nil {
		t.Error("a restart that failed was taken")
	}
	r = newEnvRig(t)
	r.errs["systemctl list-units"] = errors.New("no systemd")
	if err := r.env(false).Restart(); err == nil || r.idx("systemctl restart") >= 0 {
		t.Errorf("services that cannot be listed: %v", err)
	}
}

func TestHealthIsServicesUpNothingFailedAndTheControlSocketAnswering(t *testing.T) {
	r := newEnvRig(t)
	if err := r.env(false).Health(); err != nil {
		t.Fatalf("%v %v", err, r.log)
	}
	for _, p := range []string{"systemctl is-active --quiet kamailio.service rtpengine.service", "systemctl list-units"} {
		if r.idx(p) < 0 {
			t.Errorf("no %q: %v", p, r.log)
		}
	}
	r = newEnvRig(t)
	r.outs["systemctl list-units --type=service --state=failed"] = "osbc-lost.service loaded failed failed LoST\n"
	if err := r.env(false).Health(); err == nil {
		t.Error("a failed service was healthy")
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
	if r.idx("osbc-render -config") < 0 {
		t.Errorf("the restored configuration was not rendered again: %v", r.log)
	}
	r = newEnvRig(t)
	if err := r.env(false).RestoreConfig(); err == nil || r.idx("osbc-render") >= 0 {
		t.Errorf("a configuration that was never saved was restored: %v", err)
	}
}

func TestEveryEventIsOneCleanLine(t *testing.T) {
	r := newEnvRig(t)
	r.env(false).Audit("upgrade-refused", "reason=mount", "error=bad\nsecond line\x1b[31m")
	lines := strings.Split(strings.TrimSpace(r.out.String()), "\n")
	if len(lines) != 1 || strings.ContainsAny(r.out.String()[:len(r.out.String())-1], "\x1b") || !strings.HasPrefix(lines[0], "osbc-upgrade: upgrade-refused reason=mount") {
		t.Errorf("%q", r.out.String())
	}
}
