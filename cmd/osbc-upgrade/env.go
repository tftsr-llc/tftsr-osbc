// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

const (
	healthWait  = 90 * time.Second
	healthPause = 3 * time.Second
	healthHolds = 20 * time.Second // longer than any of our services waits before it is started again
	quiesceCode = 503              // new calls are refused with a 503 while the node is upgraded
	savedConfig = "config-saved"
	unitPattern = `^osbc-[a-z0-9-]+\.service$`
)

var unitRE = regexp.MustCompile(unitPattern)

// core are the services that carry and manage the calls: a release on which one of them does not stay up is not kept, whatever it did before.
var core = map[string]bool{"osbc-api.service": true, "osbc-ha.service": true}

// notRestarted are units of the SBC that a restart must not touch: the helpers that run as one-shots from path units, and this tool's own recovery.
var notRestarted = map[string]bool{"osbc-apply.service": true, "osbc-maint.service": true, "osbc-upgrade-recover.service": true, "osbc-upgrade-rescue.service": true, "osbc-upgrade-web.service": true, "osbc-support.service": true, "osbc-support-clean.service": true}

// options is what the real environment of an upgrade is made of; tests give it fakes.
type options struct {
	Root      string // "/" on the SBC
	StageRoot string
	ConfigDir string
	DrainWait time.Duration
	DropCalls bool // end the calls that are left when the wait is over; without it the upgrade stops
	// Force goes on although it is not known whether the media relay carries audio: a person accepted the risks (upgrade.ForcePhrase)
	Force bool
	// Journal writes a line to the system journal; nil: the events are only printed, which is enough when that output is the journal
	Journal func(line string) error
	// Leftovers asks about sessions of the media relay without a call record that carry audio; nil: the relay of this host is asked
	Leftovers func() relay.Leftovers
	Run       upgrade.Run
	RunInput  upgrade.RunInput // for a program that reads its input from stdin (osbc-apply)
	RPC       binrpc.RPC
	HAOwner   func() (int, error)
	Now       func() time.Time
	Sleep     func(time.Duration)
	Out       io.Writer
}

var errStopped = errors.New("the upgrade was stopped")

// unknownWait is how long the drain goes on with no call up and no answer about sessions without a call record: the node refuses every call, 911
// included, all that while.
const unknownWait = 3 * time.Minute

// forcedUnknownWait is how long the relay has to go on saying nothing before a forced upgrade passes over it: a slow answer or two are not enough.
const forcedUnknownWait = 30 * time.Second

// journalTo writes lines to the system log at the socket path, which on the SBC is the journal (authpriv, notice).
func journalTo(path string) func(string) error {
	return func(line string) error {
		d := net.Dialer{Timeout: time.Second}
		c, err := d.DialContext(context.Background(), "unixgram", path)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
			return err
		}
		_, err = fmt.Fprintf(c, "<85>%s", line)
		return err
	}
}

// isJournal says whether f is the stream to the journal that systemd names in JOURNAL_STREAM ("device:inode").
func isJournal(f *os.File, stream string) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && stream == fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}

// newEnv makes the Env of a real host out of the pieces of options.
func newEnv(o options) upgrade.Env {
	helper := &maint.Helper{Root: o.Root, StateDir: maint.DefaultStateDir, Run: sigstatus.Run(o.Run), RPC: o.RPC, Now: o.Now, Sleep: o.Sleep,
		Logf: func(format string, a ...any) {
			_, _ = fmt.Fprintln(o.Out, "osbc-upgrade: maint: "+upgrade.CleanLine(fmt.Sprintf(format, a...), 300))
		}, HAOwner: o.HAOwner}
	env := upgrade.Env{StageRoot: o.StageRoot, Run: upgrade.Run(o.Run)}
	leftovers := o.Leftovers
	if leftovers == nil {
		leftovers = func() relay.Leftovers {
			return sigstatus.LeftoverAudio(context.Background(), sigstatus.Run(o.Run), o.RPC, sigstatus.OpenRelay(o.Root), o.Now())
		}
	}
	env.Mountinfo = func() ([]byte, error) { return upgrade.ReadMountinfo("/proc/self/mountinfo") }
	env.Resolve = filepath.EvalSymlinks
	env.Free = upgrade.FreeBytes
	env.Lock = func() (func(), error) { return upgrade.FlockFile(filepath.Join(o.StageRoot, "lock")) }
	env.Frozen = func() bool { return freeze.FileThere(filepath.Join(o.Root, freeze.File)) }
	env.Freeze = func(on bool) error {
		p := filepath.Join(o.Root, freeze.File)
		if !on {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return nil
		}
		return os.WriteFile(p, nil, 0o644) //nolint:gosec // the management service looks at whether it is there; there is nothing in it
	}
	env.Quiesce = func() error {
		if err := tlsPairs(o, env.Audit); err != nil {
			return err
		}
		// a node that an operator quiesced on purpose would come back taking calls: it is not upgraded until they resume it
		if code, err := deploy.ReadMaintenance(o.Root); err != nil || code != 0 {
			return errors.New("the node is already quiesced, or cannot be told to be not: resume it first")
		}
		return helper.Quiesce(quiesceCode)
	}
	env.Resume = helper.Resume
	lost := false // the journal took nothing once: it is not tried again, each try can take seconds while the node is quiesced
	env.Audit = func(event string, kv ...string) {
		line := auditLine(event, kv)
		_, _ = fmt.Fprintln(o.Out, line)
		// nothing keeps the output of a run from a terminal, the console or the web interface: every event is written where it stays
		if o.Journal != nil && !lost {
			if err := o.Journal(line); err != nil {
				lost = true
				_, _ = fmt.Fprintln(o.Out, "osbc-upgrade: the record of the upgrade did not reach the system journal: "+upgrade.CleanLine(err.Error(), 200))
			}
		}
	}
	env.Drain = func() error {
		// the standby carries no call: those it lists are the active node's, and go on there. It is quiesced by now, so it does not take over.
		if helper.Standby() {
			env.Audit("calls-of-the-peer", "wait=none")
			return nil
		}
		// this can take hours, and nothing is installed yet: whoever stops it here gets the node back as it was
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(stop)
		var left relay.Leftovers // as last seen, with no call left
		calls := func() (int, error) {
			if out, err := o.Run("systemctl", "show", "kamailio", "-p", "ActiveState"); err == nil {
				if s := strings.TrimSpace(string(out)); s == "ActiveState=inactive" || s == "ActiveState=failed" {
					return 0, nil // nothing runs: there are no calls
				}
			}
			return sigstatus.CallsLeft(o.RPC)
		}
		// A session of the media relay without a call record is in no count: the restart of the relay would cut it too, so it is waited for while it carries
		// audio, and whenever that is not known
		var unknownSince time.Time
		passed := false // a forced upgrade goes on past a relay that says nothing
		// the sessions with audio when the relay last said, and those of them marked 911: only a complete answer takes their place
		var seen, sos int
		ask := func() relay.Leftovers {
			l := leftovers()
			if l.Sessions >= 0 {
				seen, sos = l.Sessions, l.Emergency
			} else {
				seen, sos = max(seen, l.Known), max(sos, l.Emergency)
			}
			return l
		}
		audio := func() error {
			return upgrade.AudioSeen(fmt.Errorf("upgrade: %d sessions of the media relay without a call record had audio when it last could say (%d of them marked 911), and it has not said since that they ended", seen, sos))
		}
		count := func() (int, error) {
			select {
			case <-stop:
				return 0, errStopped
			default:
			}
			left = relay.Leftovers{}
			n, err := calls()
			if err != nil || n > 0 {
				unknownSince = time.Time{}
				return n, err
			}
			left = ask()
			if o.Force && !passed {
				for since := o.Now(); left.Sessions < 0 && seen == 0; left = ask() {
					if o.Now().Sub(since) >= forcedUnknownWait {
						passed = true
						env.Audit("upgrade-forced-past-unknown-audio")
						break
					}
					select {
					case <-stop:
						return 0, errStopped
					default:
					}
					o.Sleep(5 * time.Second)
				}
			}
			if left.Sessions >= 0 {
				unknownSince = time.Time{}
				return left.Sessions, nil
			}
			if passed && seen == 0 {
				return 0, nil
			}
			if unknownSince.IsZero() {
				unknownSince = o.Now()
			}
			if o.Now().Sub(unknownSince) >= unknownWait {
				if seen > 0 {
					return 0, audio()
				}
				return 0, upgrade.RelayUnknown(fmt.Errorf("no call is up, and it has not been known for %d minutes whether sessions of the media relay without a call record carry audio: the upgrade gives up rather than go on refusing calls", int(unknownWait/time.Minute)))
			}
			return max(seen, 1), nil
		}
		err := upgrade.DrainCalls(count, o.Now, o.Sleep, o.DrainWait)
		if err == nil || !errors.Is(err, upgrade.ErrCalls) {
			select {
			case <-stop: // it came during the last look at the calls
				return errStopped
			default:
			}
		}
		if errors.Is(err, upgrade.ErrAudioSeen) {
			err = audio() // without the words of a count that failed: the calls were counted
		}
		if err != nil && !errors.Is(err, upgrade.ErrCalls) && !errors.Is(err, upgrade.ErrAudioSeen) && !errors.Is(err, errStopped) {
			switch {
			case left.Sessions < 0 && seen > 0:
				err = audio()
			case left.Sessions < 0:
				err = upgrade.RelayUnknown(errors.New("upgrade: it is not known whether sessions of the media relay without a call record carry audio"))
			case left.Sessions > 0:
				err = fmt.Errorf("upgrade: %d sessions of the media relay without a call record still carry audio", left.Sessions)
			}
		}
		// an unknown answer about the relay is never a reason to end anything
		if err != nil && o.DropCalls && left.Sessions >= 0 && !errors.Is(err, upgrade.ErrCalls) {
			env.Audit("upgrade-dropping-calls", "reason="+shortReason(err))
			return nil
		}
		return err
	}
	env.SaveConfig = func() error { return upgrade.SaveTree(o.ConfigDir, filepath.Join(o.StageRoot, savedConfig)) }
	env.RestoreConfig = func() error {
		if err := upgrade.RestoreTree(filepath.Join(o.StageRoot, savedConfig), o.ConfigDir, o.StageRoot); err != nil {
			return err
		}
		return render(o) // by the release that is installed now: after a rollback, the old one
	}
	env.Check = func() error {
		if err := render(o); err != nil {
			return err
		}
		err := config.CheckWithMemory(func(mb int) error {
			_, err := o.Run("kamailio", "-M", strconv.Itoa(mb), "-c", "-f", filepath.Join(o.Root, "etc/kamailio/kamailio.cfg"))
			return err
		})
		if err != nil {
			return fmt.Errorf("kamailio refuses the configuration the new release made: %w", err)
		}
		return nil
	}
	repairSteps(o, &env)
	env.Settle = func() error {
		if out, err := o.Run("osbc-settle"); err != nil {
			// its last line is the reason, and the page Upgrade is the only place where an operator can read it
			if l := strings.TrimSpace(string(out)); l != "" {
				return fmt.Errorf("the ownership, the folders or the units could not be put right: %s", upgrade.CleanLine(l[strings.LastIndexByte(l, '\n')+1:], 600))
			}
			return fmt.Errorf("the ownership, the folders or the units could not be put right: %w", err)
		}
		clearDamaged(o.Root) // the packages are whole again: the services of the calls may start
		// the packages were changed with systemd told nothing: without this everything comes up again with the units and drop-ins of the other release
		if _, err := o.Run("systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("systemd did not read the units again: %w", err)
		}
		return nil
	}
	var restarted []string // the services this run restarted: they are the ones whose health says the upgrade worked
	var helpers []string   // the services and sockets it started at the end
	env.Running = func() (upgrade.Services, error) { return running(o) }
	env.Restart = func(was upgrade.Services) error {
		// a unit that only the other release has still runs, with no file any more: it cannot be restarted, and would fail the restart of all the others
		gone, err := goneUnits(o)
		if err != nil {
			return err
		}
		if len(gone) > 0 {
			if _, err := o.Run("systemctl", append([]string{"stop"}, gone...)...); err != nil {
				env.Audit("units-not-stopped", "units="+strings.Join(gone, ","))
			}
		}
		now, err := running(o)
		if err != nil {
			return err
		}
		// what ran before the upgrade has to run after it, also when the other release broke it meanwhile; what was started since only helps
		has := func(u string) bool {
			_, err := os.Lstat(filepath.Join(o.Root, "usr/lib/systemd/system", u))
			return unitRE.MatchString(u) && !notRestarted[u] && err == nil
		}
		restarted, helpers = nil, nil
		if len(was.Units) == 0 {
			restarted = now.Units
		}
		for _, u := range was.Units {
			if has(u) {
				restarted = append(restarted, u)
			}
		}
		for _, u := range slices.Concat(was.Helpers, now.Units, now.Helpers) {
			if !slices.Contains(restarted, u) && !slices.Contains(helpers, u) && (has(u) || !slices.Contains(was.Helpers, u)) {
				helpers = append(helpers, u)
			}
		}
		restarted = slices.DeleteFunc(restarted, func(u string) bool { return slices.Contains(gone, u) })
		helpers = slices.DeleteFunc(helpers, func(u string) bool { return slices.Contains(gone, u) })
		// one that failed too often is not started again until this is forgotten
		_, _ = o.Run("systemctl", slices.Concat([]string{"reset-failed"}, restarted, []string{"rtpengine.service", "kamailio.service"})...)
		// systemd orders the jobs of one command by the units' own dependencies, not by the order of the names: two commands make the signalling service the
		// last to come up
		first, last := append(append([]string{"restart"}, restarted...), "rtpengine.service"), []string{"restart", "kamailio.service"}
		// A release with osbc-relay-restart.service restarts the two together: the signalling service waits for the calls that are being set up while the relay still works,
		// and does not wait long for a relay that hangs (docs/KEEP-CALLS.md).
		out, serr := o.Run("systemctl", "show", "osbc-relay-restart.service", "-p", "LoadState")
		together := serr == nil && strings.TrimSpace(string(out)) == "LoadState=loaded"
		if together {
			first, last = first[:len(first)-1], []string{"start", "kamailio.service", "rtpengine.service"}
		}
		if len(first) > 1 {
			if _, err := o.Run("systemctl", first...); err != nil {
				return fmt.Errorf("systemctl restart: %w", err)
			}
		}
		if together {
			if _, err := o.Run("systemctl", "start", "osbc-relay-restart.service"); err != nil {
				return fmt.Errorf("the signalling service and the media relay did not restart: %w", err)
			}
		}
		if _, err := o.Run("systemctl", last...); err != nil {
			return fmt.Errorf("the signalling service did not restart: %w", err)
		}
		restarted = append(restarted, "rtpengine.service", "kamailio.service")
		if err := keepcalls.Restarted(o.Root, true); err != nil { // both run the installed files
			env.Audit("units-note-not-cleared", "error="+upgrade.CleanLine(err.Error(), 200))
		}
		// what helps the calls and does not carry them never decides whether a release stays, nor whether the way back succeeds: one may have been broken for long
		again, start, err := enabledUnits(o)
		if err != nil {
			env.Audit("units-not-started", "error="+upgrade.CleanLine(err.Error(), 200))
			return nil
		}
		again = append(again, helpers...)
		for _, u := range start {
			if !slices.Contains(restarted, u) && !slices.Contains(helpers, u) {
				helpers = append(helpers, u)
			}
		}
		for verb, list := range map[string][]string{"restart": again, "start": start} {
			for _, u := range list { // one at a time: one that fails keeps no other from starting
				if _, err := o.Run("systemctl", verb, u); err != nil {
					env.Audit("units-not-started", "units="+u)
				}
			}
		}
		return nil
	}
	env.Health = func() error {
		units := restarted
		if len(units) == 0 { // without a restart in this run it is the signalling and the media service
			units = []string{"kamailio.service", "rtpengine.service"}
		}
		helped, _ := restartCounts(o, helpers)
		var last error
		var since time.Time // all is well since then
		var was map[string]int
		for end := o.Now().Add(healthWait); ; {
			now, err := healthy(o, units)
			switch {
			case err != nil:
				last, since = err, time.Time{}
			case since.IsZero():
				since, was = o.Now(), now
			case !maps.Equal(was, now):
				last, since = errors.New("a service that was restarted ends and is started again and again"), time.Time{}
			case o.Now().Sub(since) >= healthHolds:
				reportHelpers(o, env.Audit, helpers, helped)
				return nil
			}
			if since.IsZero() && !o.Now().Before(end) {
				return last
			}
			o.Sleep(healthPause)
		}
	}
	return env
}

// render installs the running configuration with the release that is installed now. The document is read from the store through its opened folder and handed
// to osbc-apply on its standard input, which never opens a path in the folder of the service user. It is what a commit runs: the license of the host, the password of
// the pair's database and the files of every helper are in what it writes.
func render(o options) error {
	doc, err := cfgstore.ReadRunningDocument(o.ConfigDir)
	if err != nil {
		return err
	}
	if _, err := o.RunInput("osbc-apply", doc, "install-files", "-root", o.Root); err != nil {
		return fmt.Errorf("the installed release does not accept the running configuration: %w", err)
	}
	return nil
}

// enabledUnits are the units the release starts at boot, for a host that is up already: the timers and paths to restart (their definition may be another one, and a new one is
// started), and the sockets and services to start (nothing happens to one that runs or whose condition is not met). A service that runs once is not among them: it did
// its work at the boot, or a timer or path starts it, and the recovery of an upgrade must not be started by one. A unit that an operator masked is left out.
func enabledUnits(o options) (again, start []string, err error) {
	b, err := os.ReadFile(filepath.Join(o.Root, "usr/share/osbc/units-enabled")) //nolint:gosec // a file of the package
	if err != nil {
		return nil, nil, errors.New("the list of the units of this release cannot be read")
	}
	for _, u := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(u, "osbc-") || strings.ContainsAny(u, "/ ") {
			continue
		}
		if to, err := os.Readlink(filepath.Join(o.Root, "etc/systemd/system", u)); err == nil && to == "/dev/null" {
			continue
		}
		switch filepath.Ext(u) {
		case ".timer", ".path":
			again = append(again, u)
		case ".socket":
			start = append(start, u)
		case ".service":
			def, err := os.ReadFile(filepath.Join(o.Root, "usr/lib/systemd/system", u)) //nolint:gosec // a unit of the package, a name with no slash
			if err != nil {
				return nil, nil, errors.New("a unit of this release is missing")
			}
			if !strings.Contains(string(def), "\nType=oneshot\n") {
				start = append(start, u)
			}
		}
	}
	return again, start, nil
}

// activeUnits are the services of the SBC that run now (the one-shot setup units too: they apply the new binaries), in the order systemd lists them.
func activeUnits(o options) ([]string, error) {
	return listUnits(o, "active")
}

// running are the services of ours that run now. One that systemd had to start again by itself could not stay up: it only helps, unless it is one of the core.
func running(o options) (upgrade.Services, error) {
	units, err := activeUnits(o)
	if err != nil {
		return upgrade.Services{}, err
	}
	counts, err := restartCounts(o, units) // a restart on request sets them to 0
	if err != nil {
		return upgrade.Services{}, err
	}
	var s upgrade.Services
	for _, u := range units {
		if counts[u] > 0 && !core[u] {
			s.Helpers = append(s.Helpers, u)
		} else {
			s.Units = append(s.Units, u)
		}
	}
	return s, nil
}

// goneUnits are the units of ours that run and have no unit file any more.
// Not the ones that are never restarted: this program may run in one of them, and would stop itself.
func goneUnits(o options) ([]string, error) {
	out, err := o.Run("systemctl", "list-units", "--type=service,socket,timer,path", "--state=active,activating", "--plain", "--no-legend", "--no-pager", "osbc-*")
	if err != nil {
		return nil, errors.New("the units cannot be listed")
	}
	var units []string
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[1] == "not-found" && anyUnitRE.MatchString(f[0]) && !notRestarted[f[0]] {
			units = append(units, f[0])
		}
	}
	return units, nil
}

var anyUnitRE = regexp.MustCompile(`^osbc-[a-z0-9-]+\.(service|socket|timer|path)$`)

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

// healthy: the services are up, and the control socket answers about the dialogs. It gives how often systemd had to start each of them again by itself: a service
// that ends at once is up for a moment at every new try, and only the count tells.
func healthy(o options, units []string) (map[string]int, error) {
	if _, err := o.Run("systemctl", append([]string{"is-active", "--quiet"}, units...)...); err != nil {
		return nil, errors.New("a service that was restarted is not running")
	}
	if _, err := o.RPC("core.uptime"); err != nil {
		return nil, errors.New("the signalling service does not answer on its control socket")
	}
	if _, err := sigstatus.DialogCount(o.RPC); err != nil {
		return nil, errors.New("the signalling service does not count its dialogs")
	}
	return restartCounts(o, units)
}

// restartCounts is how often systemd started each unit again by itself since it was last started or restarted on request. A socket has no such count: it is 0.
func restartCounts(o options, units []string) (map[string]int, error) {
	counts := map[string]int{}
	if len(units) == 0 {
		return counts, nil
	}
	out, err := o.Run("systemctl", append([]string{"show", "-p", "Id", "-p", "NRestarts"}, units...)...)
	if err != nil {
		return nil, errors.New("systemd does not say how often the services were started")
	}
	for _, block := range strings.Split(string(out), "\n\n") {
		id, n := "", 0
		for _, l := range strings.Split(block, "\n") {
			if v, ok := strings.CutPrefix(l, "Id="); ok {
				id = v
			} else if v, ok := strings.CutPrefix(l, "NRestarts="); ok {
				if n, err = strconv.Atoi(v); err != nil {
					return nil, errors.New("systemd does not say how often the services were started")
				}
			}
		}
		if id != "" {
			counts[id] = n
		}
	}
	return counts, nil
}

// reportHelpers says which helpers failed, or were started again and again while the health was looked at. They decide nothing.
func reportHelpers(o options, audit func(string, ...string), helpers []string, before map[string]int) {
	after, _ := restartCounts(o, helpers)
	for _, u := range helpers {
		_, err := o.Run("systemctl", "is-failed", "--quiet", u) // it succeeds for one that failed
		if err == nil || after[u] > before[u] {
			audit("units-failed", "units="+u)
		}
	}
}

// auditLine is one line of the journal: the event and key="value" pairs with every value quoted, so that a value with spaces or a new line cannot make
// a pair or a line of its own.
func auditLine(event string, kv []string) string {
	parts := []string{"osbc-upgrade:", upgrade.CleanLine(event, 60)}
	for _, p := range kv {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			k, v = "note", p
		}
		parts = append(parts, upgrade.CleanLine(k, 30)+"="+strconv.QuoteToASCII(upgrade.CleanLine(v, 300)))
	}
	return strings.Join(parts, " ")
}

func shortReason(err error) string { return upgrade.CleanLine(err.Error(), 200) }
