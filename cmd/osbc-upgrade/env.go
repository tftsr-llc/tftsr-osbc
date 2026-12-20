// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

const (
	healthWait   = 90 * time.Second
	healthPause  = 3 * time.Second
	quiesceCode  = 503 // new calls are refused with a 503 while the node is upgraded
	savedConfig  = "config-saved"
	unitPattern  = `^osbc-[a-z0-9-]+\.service$`
	maxAuditLine = 400
)

var unitRE = regexp.MustCompile(unitPattern)

// notRestarted are units of the SBC that a restart must not touch: the helpers that run as one-shots from path units, and this tool's own recovery.
var notRestarted = map[string]bool{"osbc-apply.service": true, "osbc-maint.service": true, "osbc-upgrade-recover.service": true}

// options is what the real environment of an upgrade is made of; tests give it fakes.
type options struct {
	Root      string // "/" on the SBC
	StageRoot string
	ConfigDir string
	DrainWait time.Duration
	DropCalls bool // end the calls that are left when the wait is over; without it the upgrade stops
	Run       upgrade.Run
	RPC       binrpc.RPC
	HAOwner   func() (int, error)
	Now       func() time.Time
	Sleep     func(time.Duration)
	Out       io.Writer
}

// newEnv makes the Env of a real host out of the pieces of options.
func newEnv(o options) upgrade.Env {
	helper := &maint.Helper{Root: o.Root, StateDir: maint.DefaultStateDir, Run: sigstatus.Run(o.Run), RPC: o.RPC, Now: o.Now, Sleep: o.Sleep,
		Logf: func(format string, a ...any) {
			_, _ = fmt.Fprintln(o.Out, line("osbc-upgrade: maint: "+fmt.Sprintf(format, a...)))
		}, HAOwner: o.HAOwner}
	env := upgrade.Env{StageRoot: o.StageRoot, Run: upgrade.Run(o.Run)}
	env.Mountinfo = func() ([]byte, error) { return upgrade.ReadMountinfo("/proc/self/mountinfo") }
	env.Resolve = filepath.EvalSymlinks
	env.Free = upgrade.FreeBytes
	env.Lock = func() (func(), error) { return upgrade.FlockFile(filepath.Join(o.StageRoot, "lock")) }
	env.Quiesce = func() error { return helper.Quiesce(quiesceCode) }
	env.Resume = helper.Resume
	env.Audit = func(event string, kv ...string) {
		_, _ = fmt.Fprintln(o.Out, line("osbc-upgrade: "+event+" "+strings.Join(kv, " ")))
	}
	env.Drain = func() error {
		count := func() (int, error) {
			if out, err := o.Run("systemctl", "show", "kamailio", "-p", "ActiveState"); err == nil {
				if s := strings.TrimSpace(string(out)); s == "ActiveState=inactive" || s == "ActiveState=failed" {
					return 0, nil // nothing runs: there are no calls
				}
			}
			return sigstatus.DialogCount(o.RPC)
		}
		err := upgrade.DrainCalls(count, o.Now, o.Sleep, o.DrainWait)
		if err != nil && o.DropCalls && !strings.Contains(err.Error(), "cannot be counted") {
			env.Audit("upgrade-dropping-calls", "reason="+shortReason(err))
			return nil
		}
		return err
	}
	env.SaveConfig = func() error { return upgrade.SaveTree(o.ConfigDir, filepath.Join(o.StageRoot, savedConfig)) }
	env.RestoreConfig = func() error {
		if err := upgrade.RestoreTree(filepath.Join(o.StageRoot, savedConfig), o.ConfigDir); err != nil {
			return err
		}
		return render(o) // by the release that is installed now: after a rollback, the old one
	}
	env.Check = func() error {
		if err := render(o); err != nil {
			return err
		}
		if _, err := o.Run("kamailio", "-M", strconv.Itoa(config.PrivateMemoryMB), "-c", "-f", filepath.Join(o.Root, "etc/kamailio/kamailio.cfg")); err != nil {
			return errors.New("kamailio refuses the configuration the new release made")
		}
		return nil
	}
	env.Restart = func() error {
		units, err := activeUnits(o)
		if err != nil {
			return err
		}
		args := append([]string{"restart"}, units...)
		args = append(args, "rtpengine.service", "kamailio.service") // the signalling service last: the others it depends on are up first
		if _, err := o.Run("systemctl", args...); err != nil {
			return errors.New("the services did not restart")
		}
		return nil
	}
	env.Health = func() error {
		var last error
		for end := o.Now().Add(healthWait); ; {
			if last = healthy(o); last == nil {
				return nil
			}
			if !o.Now().Before(end) {
				return last
			}
			o.Sleep(healthPause)
		}
	}
	return env
}

// render installs the running configuration with the release that is installed now.
func render(o options) error {
	doc, err := cfgstore.RunningDocument(o.ConfigDir)
	if err != nil {
		return err
	}
	if _, err := o.Run("osbc-render", "-config", doc, "-root", o.Root); err != nil {
		return errors.New("the installed release does not accept the running configuration")
	}
	return nil
}

// activeUnits are the services of the SBC that run now (the one-shot setup units too: they apply the new binaries), in the order systemd lists them.
func activeUnits(o options) ([]string, error) {
	return listUnits(o, "active")
}

func listUnits(o options, state string) ([]string, error) {
	out, err := o.Run("systemctl", "list-units", "--type=service", "--state="+state, "--plain", "--no-legend", "--no-pager", "osbc-*.service")
	if err != nil {
		return nil, errors.New("the services cannot be listed")
	}
	var units []string
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || !unitRE.MatchString(f[0]) || notRestarted[f[0]] {
			continue
		}
		units = append(units, f[0])
	}
	return units, nil
}

// healthy: the signalling and the media service are up, no service of the SBC is failed, and the control socket answers about the dialogs.
func healthy(o options) error {
	if _, err := o.Run("systemctl", "is-active", "--quiet", "kamailio.service", "rtpengine.service"); err != nil {
		return errors.New("the signalling or the media service is not running")
	}
	failed, err := listUnits(o, "failed")
	if err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d services of the SBC have failed", len(failed))
	}
	if _, err := o.RPC("core.uptime"); err != nil {
		return errors.New("the signalling service does not answer on its control socket")
	}
	if _, err := sigstatus.DialogCount(o.RPC); err != nil {
		return errors.New("the signalling service does not count its dialogs")
	}
	return nil
}

// line makes one clean line of text for the journal: printable ASCII only, cut.
func line(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < maxAuditLine; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b = append(b, c)
	}
	return string(b)
}

func shortReason(err error) string { return strings.ReplaceAll(line(err.Error()), " ", "_") }
