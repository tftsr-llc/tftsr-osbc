// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostnet"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/mediafw"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/tlspair"
)

const (
	checkTimeout   = 30 * time.Second
	restartTimeout = 90 * time.Second
	// signallingRestartTimeout is the limit of a restart of the signalling service. Its unit waits before the stop for calls that are being set up (at most
	// keepcalls.LongestWait), then writes the calls that are up, and reads them at the start (some seconds with 6000 calls), for which systemd allows 90 s. One
	// forward and one back fit the time of osbc-apply.service.
	signallingRestartTimeout = 260 * time.Second
	maxOutput                = 2048
	// guardTimeout is the limit of the look for 911 calls that still ring (osbc-restart-guard.service, which waits at most keepcalls.LongestWait).
	guardTimeout = 190 * time.Second
	// mediaProbeTimeout bounds the question whether the relay runs.
	mediaProbeTimeout = 10 * time.Second
)

// restartCommand is how the SBC makes Kamailio read a new configuration. Kamailio does not reload its script while it runs, so this
// restarts the service. The calls that are up go on (docs/KEEP-CALLS.md); its unit waits for those that are being set up.
var restartCommand = []string{"/usr/bin/systemctl", "restart", "kamailio"}

// ringingCommand has the unit look for 911 calls that still ring, as the user of the signalling service (packaging/sbc/osbc-restart-guard.service).
var ringingCommand = []string{"/usr/bin/systemctl", "start", "osbc-restart-guard.service"}

// settleCommand is the same look as the last thing before the restart, which also waits for the other calls that ring (keepcalls.Store.Settle).
var settleCommand = []string{"/usr/bin/systemctl", "start", "osbc-restart-settle.service"}

// lookForRinging runs that unit and reads what it found.
func lookForRinging(ctx context.Context) (int, error) { return lookWith(ctx, ringingCommand) }

// settleRinging is lookForRinging as the last thing before the restart.
func settleRinging(ctx context.Context) (int, error) { return lookWith(ctx, settleCommand) }

func lookWith(ctx context.Context, command []string) (int, error) {
	since := time.Now()
	if err := run(ctx, command); err != nil {
		if errors.Is(err, fs.ErrNotExist) { // there is no systemctl: nothing here can restart a service, so no call is cut
			return 0, nil
		}
		return 0, err
	}
	var g keepcalls.Guard
	if err := keepcalls.ReadJSON(keepcalls.GuardFile, &g); err != nil {
		return 0, err
	}
	if g.Time.Before(since) {
		return 0, fmt.Errorf("%s wrote nothing", command[len(command)-1])
	}
	return g.Ringing, nil
}

// reloadCommand makes Kamailio read its TLS profile again (the unit's ExecReload runs `kamcmd tls.reload`, with the rights the helper has not): calls in
// progress go on. It is `reload` and not `reload-or-restart`: a unit that cannot reload would be restarted, and one that a person stopped would be started.
// Only Reapply uses it (a revocation list that arrives or ends): a reload leaves the connections that are up on the context they were made with, which is no way to take trust away
// from a peer the operator has just changed.
var reloadCommand = []string{"/usr/bin/systemctl", "reload", "kamailio"}

// restartMediaCommand makes the media relay read a new configuration (its interfaces are read only when it starts). The sessions it holds
// are lost: calls in progress lose their audio (a Kamailio restart alone leaves the audio running).
var restartMediaCommand = []string{"/usr/bin/systemctl", "restart", "rtpengine"}

// restartBothCommand restarts the two together (packaging/sbc/osbc-relay-restart.service): the signalling service stops first, waiting for the calls that are being set up
// while the relay still works, then the relay restarts, and the signalling service starts whatever becomes of the relay, also when the helper has ended by then.
// startedBothCommand waits for the two starts and fails when one of them does.
var (
	restartBothCommand = []string{"/usr/bin/systemctl", "start", "osbc-relay-restart.service"}
	startedBothCommand = []string{"/usr/bin/systemctl", "start", "kamailio", "rtpengine"}
)

func restartBoth(ctx context.Context, run func(context.Context, []string) error) error {
	return errors.Join(run(ctx, restartBothCommand), run(ctx, startedBothCommand))
}

// enableCommand makes a unit start at boot (the applier does it for the signalling service and, with a local relay, the media relay: the image enables neither,
// so a node that restarted would have no signalling and no media until some later apply restarted them).
func enableCommand(unit string) []string { return []string{"/usr/bin/systemctl", "enable", unit} }

// disableCommand is the other way: a unit that is no longer this node's to start at boot.
func disableCommand(unit string) []string { return []string{"/usr/bin/systemctl", "disable", unit} }

// restartJournalCommand starts the unit that checks the number the apply installed, makes the drop-in of journald from it and restarts journald (journald does
// not read its drop-ins again on SIGHUP, which only rotates the files). Lowering the retention deletes the older entries at that restart. The helper does not
// write the drop-in itself: what it writes is a number.
var restartJournalCommand = []string{"/usr/bin/systemctl", "start", "osbc-journal-retention.service"}

// lostSetupCommand runs the unit that makes the LoST sidecar what its installed configuration says (packaging/sbc/osbc-lost-setup): the helper has no
// network to resolve the servers' names with and does not write unit drop-ins.
var lostSetupCommand = []string{"/usr/bin/systemctl", "restart", "osbc-lost-setup.service"}

// msrpSetupCommand runs the unit that makes the MSRP relay what its installed configuration says (packaging/sbc/osbc-msrp-setup).
var msrpSetupCommand = []string{"/usr/bin/systemctl", "restart", "osbc-msrp-setup.service"}

// siprecSetupCommand does the same for the recording service (packaging/sbc/osbc-siprec-setup).
var siprecSetupCommand = []string{"/usr/bin/systemctl", "restart", "osbc-siprec-setup.service"}

// snmpSetupTimeout is short: the agent is the last of an apply, and the time of the helper's unit has room for this much more.
const snmpSetupTimeout = 35 * time.Second

// snmpSetupCommand does the same for the SNMPv3 agent (packaging/sbc/osbc-snmp-setup).
var snmpSetupCommand = []string{"/usr/bin/systemctl", "restart", "osbc-snmp-setup.service"}

// i3SetupCommand does the same for the logging service (packaging/sbc/osbc-i3log-setup).
var i3SetupCommand = []string{"/usr/bin/systemctl", "restart", "osbc-i3log-setup.service"}

// mediaActiveCommand succeeds when the media relay is running.
var mediaActiveCommand = []string{"/usr/bin/systemctl", "is-active", "--quiet", "rtpengine"}

var signallingActiveCommand = []string{"/usr/bin/systemctl", "is-active", "--quiet", "kamailio"}

// checkCommand is Kamailio's own syntax check of the installed configuration, with so much private memory.
func checkCommand(root string, mb int) []string {
	return []string{"/usr/sbin/kamailio", "-M", strconv.Itoa(mb), "-c", "-f", filepath.Join(root, "etc/kamailio/kamailio.cfg")}
}

// The firewall of the network interface roles (docs/NETWORK.md). The rules belong to the unit osbc-firewall.service, which checks them (nft -c) and
// loads them (nft reads one file as one transaction, so it takes all of the rules or none) and removes our table when it stops. The helper only
// asks systemd, so it needs no capability of its own. The SBC owns the table "inet osbc" and nothing else.
var (
	firewallLoadCommand   = []string{"/usr/bin/systemctl", "reload-or-restart", "osbc-firewall.service"}
	firewallUnloadCommand = []string{"/usr/bin/systemctl", "stop", "osbc-firewall.service"}
	mediaFilterCommand    = []string{"/usr/bin/systemctl", "restart", "osbc-mediafw.service"}
)

// NetworkManager makes the host's network the model of the interfaces, with a way back (internal/hostnet).
type NetworkManager interface {
	// Apply makes the network the model. A change that is not the one the host has waits for its confirmation, tagged with the digest of the configuration.
	Apply(ctx context.Context, links []config.Interface, tag string) (hostnet.Pending, error)
	Confirm(ctx context.Context, tag string) error
	// Revert undoes the change that waits for its confirmation.
	Revert(ctx context.Context) error
}

// SystemApplier is the Applier of a real SBC: it renders the configuration, installs the files (all or nothing), runs Kamailio's check,
// and restarts the service. If the check or the restart fails, the files that were installed before are put back (and the service
// restarted on them), so that the SBC runs what it ran before. A configuration that changes no file does not restart anything.
type SystemApplier struct {
	Root string // "/" on the SBC
	// Entitlements says what the license allows; nil means the free edition.
	Entitlements func() license.Entitlements
	// Runtime says what the host knows that the configuration does not (which TLS contexts have a good revocation list); nil means nothing.
	Runtime func(config.Config) render.Runtime
	// AfterApply runs after a configuration went live, with the Runtime it was rendered with; it cannot fail the apply.
	AfterApply func(config.Config, render.Runtime)
	Check      func(context.Context) error
	Restart    func(context.Context) error
	// Reload makes the running service read its TLS profile again (Reapply). Nil: Reapply is refused.
	Reload func(context.Context) error
	// RestartMedia restarts the media relay; it runs, before Restart, when the relay's configuration changed or the relay is not running
	// (MediaDown). Nil does nothing.
	RestartMedia func(context.Context) error
	// RestartBoth restarts the two for a new configuration of the relay: the signalling service waits for the calls that are being set up while the relay still works.
	// Nil: the relay is restarted first, and then the signalling service.
	RestartBoth func(context.Context) error
	// Enable makes a unit start at boot (nil: nothing is enabled). It is called, once a configuration is live, for kamailio and, when the relay is this host's own,
	// for rtpengine.
	Enable func(ctx context.Context, unit string) error
	// Disable stops a unit from starting at boot (nil: nothing is disabled): the media relay, when the configuration moves it to another host.
	Disable func(ctx context.Context, unit string) error
	// MediaDown says whether the media relay is not running. Nil means it is running.
	MediaDown func(context.Context) bool
	// FirewallHostCheck says whether the host can take the model of the interfaces (each link exists and has its addresses): rules written for a
	// link the host does not have would drop everything. FirewallLoad checks and loads the installed rules, FirewallUnload removes our table. They
	// run only for a configuration with interfaces (or one that had them): a configuration without leaves the host's firewall alone. Nil does nothing.
	// Network is the host's network (nil leaves it alone). It is made first, so that the links the rules name are there, and put back when
	// anything after it fails.
	Network NetworkManager
	// FirewallHostCheck says whether the host can take the model of the interfaces (each link exists and has its addresses): rules written for a
	FirewallHostCheck func(config.Config) error
	FirewallLoad      func(context.Context) error
	FirewallUnload    func(context.Context) error
	// MediaFilter looks up the host names of the media filter (osbc-mediafw.service), before the rules that include them are loaded. It cannot fail the apply:
	// the timer runs it again, and the alarm media.filter says what it could not do. Nil does nothing.
	MediaFilter func(context.Context) error
	// HAService starts ("enable") or stops and disables ("disable") the HA service of the node (osbc-ha) when the file it reads, which
	// this applier writes into /etc/osbc-ha, appears or goes. It runs after the configuration is live and cannot fail the apply: the signalling is what
	// makes a configuration live, and a service that is not running is the alarm ha.status.unknown. Nil does nothing.
	HAService func(ctx context.Context, action string) error
	// RestartJournal makes journald take the retention (logging.retention_days) when an apply installed, changed or removed the file that holds it. It runs
	// last, after the services came up on the new files, and cannot fail the apply (the age of the journal is not what makes a configuration live). A failure
	// is kept for the caller: TakeJournalRestartFailed. Nil does nothing.
	RestartJournal func(context.Context) error

	// LoSTSetup makes the LoST sidecar what the installed files say: running, with its port held, when its configuration is there, and stopped when it is
	// not (osbc-lost-setup.service). It runs before the signalling service that calls the sidecar is restarted, and after the restart that stops calling
	// it. Nil does nothing.
	LoSTSetup func(context.Context) error
	// MSRPSetup makes the MSRP relay what the installed file says: running when its configuration is there, stopped when it is not
	// (osbc-msrp-setup.service). The same order as the LoST sidecar's applies: before the signalling service is restarted, and after it where it goes.
	MSRPSetup func(context.Context) error
	// I3Setup does the same for the logging service (osbc-i3log-setup.service).
	I3Setup func(context.Context) error
	// SIPRECSetup does the same for the recording service (osbc-siprec-setup.service). Nothing in the signalling service's script calls it: it is set up on its
	// own and a change of it drops no call.
	SIPRECSetup func(context.Context) error
	// SNMPSetup does the same for the SNMPv3 agent (osbc-snmp-setup.service). No call depends on it, so an agent that cannot be set up does not undo the
	// configuration: it is logged, and the alarm snmp.status.unknown says it.
	SNMPSetup func(context.Context) error
	// SNMPPasswords reads the passwords of the agent's users, for ApplySNMP (nil: it is refused).
	SNMPPasswords func(config.Config) map[string]string

	// CallsUp counts the calls that are up or being set up, for ApplyIdle. Nil, or an error: the number is not known, and ApplyIdle waits.
	CallsUp func(context.Context) (int, error)

	// RestartReport reads what a restart of the signalling service that began at the time did to the calls. Nil: it is not known.
	RestartReport func(since time.Time) *keepcalls.Report

	// Ringing waits for the 911 calls that ring, as long as a restart may wait for them, and says how many still do. It is asked before a change that restarts the
	// signalling service; an error counts as a call that may ring. Nil: nothing is asked (a test).
	Ringing func(context.Context) (int, error)
	// Settle is Ringing as the last thing before the restart: it also waits for the other calls that ring, so that the stop follows at once. Nil: Ringing.
	Settle func(context.Context) (int, error)
	// SignallingRuns says whether the signalling service runs. The way back after a failed restart does not restart one that runs over a ringing 911 call. Nil:
	// it is taken not to run.
	SignallingRuns func(context.Context) bool

	journalFailed atomic.Bool
	report        atomic.Pointer[keepcalls.Report]
}

// TakeJournalRestartFailed says whether the last apply installed a change of the retention of the journal that journald did not take, and forgets it. The
// audit record of the change carries it (journal_restart=failed): the operator must know that the old retention still runs.
func (a *SystemApplier) TakeJournalRestartFailed() bool { return a.journalFailed.Swap(false) }

// NewSystemApplier is a SystemApplier with the real commands.
func NewSystemApplier(root string) *SystemApplier {
	return &SystemApplier{
		Root: root,
		Check: func(ctx context.Context) error {
			return config.CheckWithMemory(func(mb int) error { return run(ctx, checkCommand(root, mb)) })
		},
		Restart:      func(ctx context.Context) error { return run(ctx, restartCommand) },
		Reload:       func(ctx context.Context) error { return run(ctx, reloadCommand) },
		RestartMedia: func(ctx context.Context) error { return run(ctx, restartMediaCommand) },
		RestartBoth:  func(ctx context.Context) error { return restartBoth(ctx, run) },
		Enable:       func(ctx context.Context, unit string) error { return run(ctx, enableCommand(unit)) },
		Disable:      func(ctx context.Context, unit string) error { return run(ctx, disableCommand(unit)) },
		MediaDown:    func(ctx context.Context) bool { return run(ctx, mediaActiveCommand) != nil },

		FirewallHostCheck: hostHasLinks,
		FirewallLoad:      func(ctx context.Context) error { return run(ctx, firewallLoadCommand) },
		FirewallUnload:    func(ctx context.Context) error { return run(ctx, firewallUnloadCommand) },
		MediaFilter:       func(ctx context.Context) error { return run(ctx, mediaFilterCommand) },
		HAService:         haService,
		RestartJournal:    func(ctx context.Context) error { return run(ctx, restartJournalCommand) },
		LoSTSetup:         func(ctx context.Context) error { return run(ctx, lostSetupCommand) },
		MSRPSetup:         func(ctx context.Context) error { return run(ctx, msrpSetupCommand) },
		I3Setup:           func(ctx context.Context) error { return run(ctx, i3SetupCommand) },
		SIPRECSetup:       func(ctx context.Context) error { return run(ctx, siprecSetupCommand) },
		SNMPSetup:         func(ctx context.Context) error { return run(ctx, snmpSetupCommand) },
		RestartReport:     keepcalls.ReadReport,
		Ringing:           lookForRinging,
		Settle:            settleRinging,
		SignallingRuns:    func(ctx context.Context) bool { return run(ctx, signallingActiveCommand) == nil },
	}
}

// run runs one command (an argument list: no shell) and returns an error holding the start of its output when it fails.
func run(ctx context.Context, argv []string) error {
	if len(argv) == 0 {
		return errors.New("no command to run")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // fixed program names; the arguments are ours
	var out bytes.Buffer
	w := &limitedWriter{w: &out, n: maxOutput} // one writer for both streams: os/exec then serializes the writes
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Run(); err != nil {
		msg := bytes.TrimSpace(out.Bytes())
		if len(msg) > 0 {
			return fmt.Errorf("%s: %w: %s", argv[0], err, msg)
		}
		return fmt.Errorf("%s: %w", argv[0], err)
	}
	return nil
}

// limitedWriter keeps the first n bytes it is given and drops the rest.
type limitedWriter struct {
	w *bytes.Buffer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		if len(p) > room {
			l.w.Write(p[:room])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}

// Apply makes c the configuration the SBC runs, or leaves it running what it ran. The host's network comes first; whatever fails after it puts it back.
func (a *SystemApplier) Apply(c config.Config) error { return a.applyRun(c, &applyRun{}) }

// ApplyIdle is Apply for a change that nobody at the SBC looks at. What the files say decides: a change that touches no service of the calls is applied; one that does is applied
// only when no call is up, and is otherwise a *CallsUpError, with everything as it was. That includes a restart of the signalling service, which keeps the calls that are up
// but cuts those that ring for more than a minute. The calls are counted again just before the first service is touched.
func (a *SystemApplier) ApplyIdle(c config.Config) error { return a.applyRun(c, &applyRun{idle: true}) }

// ApplyCutting is Apply for a change that a person has made knowing that a 911 call rings, which the restart then cuts (they typed keepcalls.CutRingingPhrase).
func (a *SystemApplier) ApplyCutting(c config.Config) error {
	return a.applyRun(c, &applyRun{cut: true})
}

// ApplyLeftOver is Apply, or with cut ApplyCutting, for a commit or a rollback that a person asks for. It also restarts the services that an earlier apply left on
// other files, although no file changes: the restart of the media relay cuts the audio of answered calls, so the one who asks has been asked about that.
func (a *SystemApplier) ApplyLeftOver(c config.Config, cut bool) error {
	return a.applyRun(c, &applyRun{cut: cut, left: true})
}

// applyRun is one apply: whether it waits for the calls, whether it may cut one that rings, and whether it left a change of the network to confirm.
// left: a person asks for the change, so what an earlier one left on other files is restarted too (keepcalls.StaleFile).
type applyRun struct{ idle, cut, left, netPending bool }

// noneRinging is nil when no 911 call rings that a restart would cut.
func (a *SystemApplier) noneRinging(look func(context.Context) (int, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), guardTimeout)
	defer cancel()
	n, err := look(ctx)
	if err != nil {
		log.Printf("cfgstore: it cannot be said whether a 911 call rings: %v", err)
		return &keepcalls.RingingError{Calls: -1}
	}
	if n > 0 {
		return &keepcalls.RingingError{Calls: n}
	}
	return nil
}

// restartsSignalling says whether putting these files in place restarts the signalling service, before anything is touched.
func restartsSignalling(c config.Config, old, files render.Files) bool {
	var changed []string
	for n := range files {
		if n != maintFile && old[n] != files[n] {
			changed = append(changed, n)
		}
	}
	for n := range old {
		if _, still := files[n]; !still && n != maintFile && n != relayFile {
			changed = append(changed, n)
		}
	}
	sides := sidecars(c)
	return impactOfChange(servicesChanged(changed, sides, old, files), sides).Signalling
}

func (a *SystemApplier) applyRun(c config.Config, r *applyRun) error {
	err := a.apply(c, r)
	if err != nil && r.netPending {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		defer cancel()
		if rerr := a.Network.Revert(ctx); rerr != nil {
			err = fmt.Errorf("%w; and the host's network could not be put back: %w", err, rerr)
		}
	}
	return err
}

// tlsProfile is the generated file that names the revocation lists.
const tlsProfile = "tls.cfg"

// Reapply gives the signalling service the TLS profile that the running configuration renders to now, because the revocation lists that are good changed. Nobody
// asked for it, so it never restarts anything (a restart ends every call) and takes nothing else with it: whatever else the host would render differently
// today waits for a commit. The profile is loaded also when the file says the same already: that does not prove that the service ever read it.
func (a *SystemApplier) Reapply(c config.Config) error {
	if a.Reload == nil {
		return errors.New("this host cannot load the TLS profile without a restart")
	}
	unlock, err := deploy.LockPair(a.Root, pairLockWait)
	if err != nil {
		return err
	}
	defer unlock()
	var rt render.Runtime
	if a.Runtime != nil {
		rt = a.Runtime(c)
	}
	now, err := render.TLSProfile(c, rt)
	if err != nil {
		return err
	}
	installed, err := deploy.Snapshot(a.Root)
	if err != nil {
		return err
	}
	was, there := installed[tlsProfile]
	if now == "" || !there {
		return errors.New("the running configuration has no TLS profile to load again: it takes a commit")
	}
	if withoutLists(now) != withoutLists(was) {
		return errors.New("the TLS profile would change by more than its revocation lists: it takes a commit")
	}
	if err := a.loadProfile(now, was); err != nil {
		return err
	}
	if a.AfterApply != nil {
		a.AfterApply(c, rt)
	}
	return nil
}

// withoutLists is a TLS profile with the lines left out that name a revocation list.
func withoutLists(profile string) string {
	lines := strings.Split(profile, "\n")
	return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, "crl = ") }), "\n")
}

// loadProfile puts a TLS profile in place, has it checked and loads it. When it is refused, the one before is put back, and loaded again if the service was asked
// to read the new one.
func (a *SystemApplier) loadProfile(now, was string) error {
	step := func(limit time.Duration, f func(context.Context) error) error {
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		return f(ctx)
	}
	// a load with a pair that does not match is refused as a whole, and the service keeps what it has: say which files, and leave the profile alone
	if err := tlspair.CheckProfile(a.Root, now, func(e error) { log.Printf("cfgstore: warning: %v", e) }); err != nil {
		return fmt.Errorf("the signalling service would not load the TLS profile: %w", err)
	}
	if err := deploy.Replace(a.Root, tlsProfile, now); err != nil {
		return err
	}
	if err := step(checkTimeout, a.Check); err != nil {
		err = fmt.Errorf("the kamailio check refused the TLS profile: %w", err)
		if rerr := deploy.Replace(a.Root, tlsProfile, was); rerr != nil {
			return fmt.Errorf("%w; and the previous one could not be put back: %w", err, rerr)
		}
		return err
	}
	if err := step(restartTimeout, a.Reload); err != nil {
		err = fmt.Errorf("the signalling service did not load the TLS profile: %w", err)
		if rerr := deploy.Replace(a.Root, tlsProfile, was); rerr != nil {
			return fmt.Errorf("%w; and the previous one could not be put back: %w", err, rerr)
		}
		if rerr := step(restartTimeout, a.Reload); rerr != nil {
			return fmt.Errorf("%w; and it did not load the previous one either: %w", err, rerr)
		}
		return err
	}
	return nil
}

// pairLockWait is how long an apply of a pair waits for a quiesce command that is running.
const pairLockWait = 30 * time.Second

// installLockWait is the same for the files of an upgrade: longer than a load of the TLS profile that goes wrong can take (its check and two loads, each with
// its limit), because giving up fails the upgrade or its way back, and shorter than the 5 minutes osbc-upgrade gives osbc-apply.
const installLockWait = 4 * time.Minute

// ConfirmNetwork confirms the change of the host's network that belongs to the configuration with this digest. An applier with no host network
// has nothing to confirm.
func (a *SystemApplier) ConfirmNetwork(tag string) error {
	if a.Network == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	return a.Network.Confirm(ctx, tag)
}

func (a *SystemApplier) apply(c config.Config, r *applyRun) error {
	a.tellOwnFence(c)
	if c.HA != nil {
		// Until a quiesced standby is kept from taking over, a node of a pair is never quiesced (docs/MAINTENANCE.md). The lock keeps a
		// quiesce from starting while this host becomes one.
		unlock, err := deploy.LockPair(a.Root, pairLockWait)
		if err != nil {
			return err
		}
		defer unlock()
		if code, err := deploy.ReadMaintenance(a.Root); err != nil || code != 0 {
			return fmt.Errorf("this SBC is quiesced (or its quiesce state cannot be read): cancel the quiesce before it is a node of a pair")
		}
	}
	var rt render.Runtime
	if a.Runtime != nil {
		rt = a.Runtime(c)
	}
	err := a.applyWith(c, rt, r)
	if err == nil && a.AfterApply != nil {
		a.AfterApply(c, rt) // what the host keeps beside the files (where the revocation lists come from, and which contexts the profile names a list for)
	}
	if err == nil {
		a.syncHA(c)
	}
	return err
}

// journalFile is the generated name of the retention drop-in of journald.
const journalFile = "journal-retention-days"

// applyWith makes the files live (applyFiles). The drop-in of journald is not read by a service the applier restarts, so a change of it alone restarts
// nothing of the signalling, and journald is restarted only once everything else has succeeded.
func (a *SystemApplier) applyWith(c config.Config, rt render.Runtime, r *applyRun) error {
	var journal bool
	a.journalFailed.Store(false)
	a.report.Store(nil)
	err := a.applyFiles(c, rt, r, &journal)
	if err == nil {
		a.enableForBoot(c)
		if serr := a.setUpSNMP(); serr != nil {
			log.Printf("cfgstore: %v", serr) // the management service asks for it again (ApplySNMP)
		}
	}
	if err != nil || a.RestartJournal == nil {
		return err
	}
	// The unit does nothing when the drop-in holds the value, so it is started whenever the drop-in could differ from the number: a change, a number that is
	// there, or a drop-in that is still there without one. A start that failed is thus tried again by the next apply (the helper is a new process each time and
	// remembers nothing).
	if !journal && !fileExists(filepath.Join(a.Root, "etc/osbc-journal/retention_days")) && !fileExists(filepath.Join(a.Root, "etc/systemd/journald.conf.d/61-osbc-retention.conf")) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
	defer cancel()
	if rerr := a.RestartJournal(ctx); rerr != nil {
		a.journalFailed.Store(true)
		log.Printf("cfgstore: the log retention was not taken by journald (osbc-journal-retention.service): %v", rerr)
	}
	return nil
}

// enableForBoot makes the services of a configuration that is live start at boot: kamailio, and rtpengine when its relay is this host's own. It runs on every
// successful apply, an identical one too (enable is idempotent), so a node whose enable failed gets it with the next apply. A failure is logged and is no reason
// to undo a configuration that is live. A node with no configuration never gets here, so it starts neither.
func (a *SystemApplier) enableForBoot(c config.Config) {
	if a.Disable != nil && a.RestartMedia != nil && !render.LocalRelay(c) {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		if err := a.Disable(ctx, "rtpengine"); err != nil {
			log.Printf("cfgstore: rtpengine was not disabled for the next boot: %v", err)
		}
		cancel()
	}
	if a.Enable == nil {
		return
	}
	units := []string{"kamailio"}
	if a.RestartMedia != nil && render.LocalRelay(c) {
		units = append(units, "rtpengine")
	}
	for _, u := range units {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		err := a.Enable(ctx, u)
		cancel()
		if err != nil {
			log.Printf("cfgstore: %s was not enabled for the next boot: %v", u, err)
		}
	}
}

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// files makes every file of a configuration, with what the license allows and the host knows.
func (a *SystemApplier) files(c config.Config, rt render.Runtime) (render.Files, error) {
	ent := license.Free()
	if a.Entitlements != nil {
		ent = a.Entitlements()
	}
	files, err := render.KamailioWith(c, ent, rt)
	if err != nil {
		return nil, err
	}
	for _, add := range []func(string, config.Config, render.Files) error{addLoSTTLSFiles, addMSRPSFiles, addSIPRECFiles, addI3Files} {
		if err := add(a.Root, c, files); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// InstallFiles writes the files an apply writes and restarts no service of the calls: osbc-upgrade runs it, by the release that is installed now, on a node that is
// quiesced, and checks and restarts everything itself. The host's network is not touched. The file of the HA service, and its database, are made what the
// configuration says as in an apply (nothing happens where they are). There is no way back here: that is the upgrade's.
func (a *SystemApplier) InstallFiles(c config.Config) error {
	unlock, err := deploy.LockPair(a.Root, installLockWait) // a load of the TLS profile that is still running must not put its file over the new one
	if err != nil {
		return err
	}
	defer unlock()
	var rt render.Runtime
	if a.Runtime != nil {
		rt = a.Runtime(c)
	}
	files, err := a.files(c, rt)
	if err != nil {
		return err
	}
	if _, err := deploy.Install(a.Root, files); err != nil {
		return err
	}
	if a.AfterApply != nil {
		a.AfterApply(c, rt)
	}
	a.syncHA(c)
	return nil
}

// applyFiles is the rest of applyWith; journal is set when the drop-in of journald was installed, changed or removed.
func (a *SystemApplier) applyFiles(c config.Config, rt render.Runtime, r *applyRun, journal *bool) error {
	files, err := a.files(c, rt)
	if err != nil {
		return err
	}
	var stale, staleRelay bool // only for a person: an apply that the machine makes by itself restarts nothing for what an earlier one left
	if r.left {
		stale, staleRelay = keepcalls.Stale(a.Root)
	}
	// A 911 call that is ringing is not cut by a change: it is waited for, before the host's network or anything else is touched.
	ask := a.Ringing != nil && !r.cut
	if ask {
		before, err := deploy.Snapshot(a.Root)
		if err != nil {
			return err
		}
		if stale || restartsSignalling(c, before, files) {
			if err := a.noneRinging(a.Ringing); err != nil {
				return err
			}
		}
	}
	// also for a configuration with no interfaces: a change of the network that waits for its confirmation is undone by it (the revert of a commit
	// that was made on a configuration with none), and with nothing waiting the host is left alone
	if a.Network != nil {
		if r.idle {
			if err := a.networkIdle(c); err != nil {
				return err
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		p, err := a.Network.Apply(ctx, c.NetworkLinks(), Digest(c))
		cancel()
		if err != nil {
			return err
		}
		r.netPending = p.Tag != ""
	}
	old, err := deploy.Snapshot(a.Root)
	if err != nil {
		return err
	}
	// The host is asked only when the rules change: an unconfirmed change that cut the operator off must still be reverted when the host has
	// changed since (the revert is an apply of the previous configuration), and a change that leaves the rules alone does not need it.
	if rules, ok := files["osbc.nft"]; ok && rules != old["osbc.nft"] && a.FirewallHostCheck != nil {
		if err := a.FirewallHostCheck(c); err != nil {
			return err
		}
	}
	// before Install, which would do the same without a word
	replaced, err := deploy.RepairState(a.Root)
	if err != nil {
		return err
	}
	if replaced {
		log.Print("cfgstore: the quiesce state was damaged and is replaced: the SBC takes calls. Quiesce it again if that was meant.")
	}
	changed, err := deploy.Install(a.Root, files)
	if err != nil {
		return err
	}
	// the file of the retention is in the snapshot, so a failure after this point puts it back with the others (journald is told only when everything
	// succeeded, so it never saw the new value)
	*journal = slices.Contains(changed, journalFile)
	sides := sidecars(c)
	for i, setup := range []func(context.Context) error{a.LoSTSetup, a.MSRPSetup, a.I3Setup, a.SIPRECSetup} {
		sides[i].setup = setup
	}
	changed = servicesChanged(changed, sides, old, files)
	if stale { // the services run other files than these: as if they had just changed
		again := []string{"kamailio.cfg"}
		if staleRelay {
			again = append(again, relayFile)
		}
		for _, n := range again {
			if !slices.Contains(changed, n) {
				changed = append(changed, n)
			}
		}
	}
	impact := impactOfChange(changed, sides)
	// The LoST sidecar sends to the logging service's port: the service is set up first where it is wanted (the port is held before the sidecar can send)
	// and last where it goes (the sidecar stops sending before the port is let go).
	lostSide, i3Side := sides[0], sides[2]
	msrpSide, siprecSide := sides[1], sides[3]
	portFirst := func(held bool) {
		if held {
			sides = []*sidecar{i3Side, lostSide, msrpSide, siprecSide}
		} else {
			sides = []*sidecar{lostSide, msrpSide, siprecSide, i3Side}
		}
	}
	portFirst(c.I3Logging != nil)
	localRelay := a.RestartMedia != nil && render.LocalRelay(c) // a relay on another host is not ours to restart
	relayDown := func() bool {
		if !localRelay || a.MediaDown == nil {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), mediaProbeTimeout)
		defer cancel()
		return a.MediaDown(ctx)
	}
	_, fwNow := files["osbc.nft"]
	fwCmd := func(f func(context.Context) error) error {
		if f == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
		defer cancel()
		return f(ctx)
	}
	// loadRules loads the installed rules, with the addresses of the media filter's host names looked up first when the installed files have the filter
	loadRules := func() error {
		if _, err := os.Stat(filepath.Join(a.Root, mediafw.ConfigPath)); err == nil {
			if err := fwCmd(a.MediaFilter); err != nil {
				log.Printf("cfgstore: warning: the media filter did not run, the host names it lets in are looked up by its timer: %v", err)
			}
		}
		return fwCmd(a.FirewallLoad)
	}
	undone := false // the previous files are back: only then are the previous rules those of the file on disk
	undo := func(why error) error {
		if rerr := deploy.Restore(a.Root, old); rerr != nil {
			return fmt.Errorf("%w; and the previous files could not be put back: %w", why, rerr)
		}
		undone = true
		return why
	}
	// sideFailed puts the previous files back after a sidecar could not be set up, and sets up on them every sidecar that was set up on the new ones.
	sideFailed := func(why error) error {
		err := undo(why)
		if undone {
			portFirst(i3Side.had)
			for _, s := range sides {
				if !s.tried {
					continue
				}
				if e := s.run(); e != nil {
					err = fmt.Errorf("%w; and %s was not set up on the previous files either: %w", err, s.what, e)
				}
			}
		}
		return err
	}
	// setUp sets up the sidecars that have something new to read and pass the test.
	setUp := func(pick func(*sidecar) bool) error {
		for _, s := range sides {
			if !s.changed || !pick(s) {
				continue
			}
			s.tried = true
			if err := s.run(); err != nil {
				return fmt.Errorf("%s was not set up: %w", s.what, err)
			}
		}
		return nil
	}
	// idle says whether a change that waits for the calls can go on.
	idle := func() error {
		if !r.idle || !impact.Any() {
			return nil
		}
		return a.noCalls()
	}
	if err := idle(); err != nil {
		return undo(err)
	}
	// alone: nothing else changes with it, so there is no restart it has to come before
	if len(changed) == 0 || len(changed) == 1 && changed[0] == "osbc.nft" {
		if err := setUp(func(*sidecar) bool { return true }); err != nil {
			return sideFailed(err)
		}
	}
	if len(changed) == 0 {
		// The rules are loaded again: the file is the one that was loaded (nft takes it as one transaction, so this is harmless), and it puts the
		// rules back after something flushed the ruleset or the helper stopped between installing the file and loading it.
		if fwNow {
			if err := loadRules(); err != nil {
				return fmt.Errorf("the firewall rules did not load: %w", err)
			}
		}
		// Nothing to install. A relay that an earlier apply left down is still brought up (Kamailio would probe a relay that is not there).
		if relayDown() {
			ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
			defer cancel()
			if err := a.RestartMedia(ctx); err != nil {
				return fmt.Errorf("the media relay is not running and did not restart: %w", err)
			}
		}
		return nil
	}
	// The rules are loaded before the services restart (the unit checks them, and a load is one transaction), and put back, with the files, when
	// the services do not come up. A change of the rules alone restarts nothing: it does not touch the signalling, and a restart drops its calls.
	fwChanged := slices.Contains(changed, "osbc.nft")
	_, fwBefore := old["osbc.nft"]
	loadFirewall := func() error {
		if !fwChanged {
			return nil
		}
		if fwNow {
			return loadRules()
		}
		return fwCmd(a.FirewallUnload)
	}
	if len(changed) == 1 && fwChanged {
		if err := loadFirewall(); err != nil {
			return sideFailed(fmt.Errorf("the firewall rules did not load: %w", err))
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	cerr := a.Check(ctx)
	cancel()
	if cerr != nil {
		return undo(fmt.Errorf("the kamailio check refused the configuration: %w", cerr))
	}
	// Kamailio's check does not read the certificates and keys, and a start with a pair that does not match ends: the way back below would be a restart too, and the
	// files are not among those it puts back. So nothing is restarted or reloaded, and the service keeps the pair it has.
	if err := tlspair.CheckProfile(a.Root, files["tls.cfg"], func(e error) { log.Printf("cfgstore: warning: %v", e) }); err != nil {
		return undo(fmt.Errorf("the signalling service would not start: %w", err))
	}
	// firewallBack puts the firewall as it was before this change: the old file is installed again by undo, so the old rules load from it (and when
	// the files could not be put back, the file on disk is the new one and loading it would say the opposite of what happened).
	firewallBack := func() error {
		if !fwChanged || !undone {
			return nil
		}
		if fwBefore {
			return loadRules()
		}
		return fwCmd(a.FirewallUnload)
	}
	if err := idle(); err != nil { // the check takes some seconds
		return undo(err)
	}
	if err := loadFirewall(); err != nil {
		return undo(fmt.Errorf("the firewall rules did not load: %w", err))
	}
	// Before the restart: the signalling service must not call a port nobody holds.
	err = setUp(func(s *sidecar) bool { return s.wanted })
	// The relay is restarted when its file changed, or when it is not running (an earlier apply may have left it down, and Kamailio
	// would then start against a relay that is not there).
	media := localRelay && slices.Contains(changed, "rtpengine.conf")
	// A relay found down while its file is unchanged is tried, but it does not hold up the change: the operator must still be able to fix
	// the signalling while the media is broken (the failure is logged; the relay was down before this change too).
	mediaDownOnly := false
	if localRelay && !media && relayDown() {
		media, mediaDownOnly = true, true
	}
	restartMedia := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		defer cancel()
		if err := a.RestartMedia(ctx); err != nil {
			return fmt.Errorf("the media relay did not restart: %w", err)
		}
		return nil
	}
	restartKamailio := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), signallingRestartTimeout)
		defer cancel()
		since := time.Now()
		err := a.Restart(ctx)
		a.noteRestart(since)
		return err
	}
	if err == nil {
		err = idle() // the last look before the restart
	}
	// A relay that was found down with an unchanged file is tried first: nothing is to come between the last look and the restart.
	if err == nil && mediaDownOnly {
		if e := restartMedia(); e != nil {
			fmt.Fprintln(os.Stderr, "osbc-apply:", e, "(the relay was down before this change; the change goes on)")
			media = false
		}
	}
	lastLook := a.Settle
	if lastLook == nil {
		lastLook = a.Ringing
	}
	if err == nil && ask && impact.Signalling {
		err = a.noneRinging(lastLook) // also one that came while the files were checked, or while the other calls that ring are waited for
		var ringing *keepcalls.RingingError
		if errors.As(err, &ringing) {
			ringing.Late = true
		}
	}
	if err != nil {
		err = sideFailed(err)
		if e := firewallBack(); e != nil {
			err = fmt.Errorf("%w; and the previous firewall rules did not load again: %w", err, e)
		}
		return err
	}
	// A new file of the relay restarts both, the signalling service waiting for its calls before the relay goes.
	both := media && !mediaDownOnly && a.RestartBoth != nil
	restartBoth := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout+signallingRestartTimeout)
		defer cancel()
		since := time.Now()
		err := a.RestartBoth(ctx)
		a.noteRestart(since)
		if err != nil {
			return fmt.Errorf("the signalling service and the media relay did not both restart: %w", err)
		}
		return nil
	}
	// Forward: the relay first, and Kamailio (which probes the relay as it starts) only if the relay came up.
	var rerr error
	kamailioTried := false
	note := func(err error) {
		if err != nil {
			log.Printf("cfgstore: what the services run was not noted: %v", err)
		}
	}
	note(keepcalls.MarkStale(a.Root, media && !mediaDownOnly))
	if both {
		rerr = restartBoth()
	} else if media && !mediaDownOnly {
		rerr = restartMedia()
	}
	if rerr == nil && !both {
		kamailioTried = true
		rerr = restartKamailio()
	}
	if rerr != nil {
		err := undo(fmt.Errorf("the services did not restart on the new configuration: %w", rerr))
		if e := firewallBack(); e != nil {
			err = fmt.Errorf("%w; and the previous firewall rules did not load again: %w", err, e)
		}
		// Back on the previous files: both are tried whatever the first one does, so that a relay that will not start on the old file
		// cannot keep Kamailio (the signalling) down too.
		var errs, aside []error // the services of the calls, and the sidecars, which say nothing about those
		portFirst(i3Side.had)
		for _, s := range sides {
			if s.tried && undone {
				if e := s.run(); e != nil {
					aside = append(aside, e)
				}
			}
		}
		// A service that runs is not restarted over a ringing 911 call: a restart that failed has mostly not stopped it at all. One that does not run is.
		var held error
		if ask && (both || kamailioTried) {
			if e := a.noneRinging(lastLook); e != nil && a.SignallingRuns != nil {
				ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
				if a.SignallingRuns(ctx) {
					held = e
				}
				cancel()
			}
		}
		switch {
		case both && held == nil:
			if e := restartBoth(); e != nil {
				errs = append(errs, e)
			}
		case media && !mediaDownOnly && (!both || relayDown()): // a relay whose file did not change is not restarted again
			if e := restartMedia(); e != nil {
				errs = append(errs, e)
			}
		}
		if held != nil {
			// not wrapped: the change was not refused as a whole, and this is no reason to wait and try again by itself
			log.Printf("cfgstore: the signalling service was not restarted on the previous files: %v", held)
			err = fmt.Errorf("%w; the previous files are back, but the signalling service was not restarted on the previous files: a 911 call rings, or it is not known", err)
		}
		if kamailioTried && held == nil { // never restarted on the way forward: it still runs what it ran
			if e := restartKamailio(); e != nil {
				errs = append(errs, e)
			}
		}
		if len(errs) > 0 {
			err = fmt.Errorf("%w; and they did not restart on the previous files either: %w", err, errors.Join(errs...))
		}
		if len(errs) == 0 && held == nil {
			note(keepcalls.Restarted(a.Root, media || !localRelay)) // a relay on another host is not noted here
		} else {
			note(keepcalls.MarkLeft(a.Root))
			err = fmt.Errorf("%w; the signalling service may not run the installed configuration (alarm config.services.stale): a rollback to the running version restarts the services, and asks first where that costs audio", err)
		}
		if len(aside) > 0 {
			err = fmt.Errorf("%w; and a helper service was not set up on the previous files either: %w", err, errors.Join(aside...))
		}
		return err
	}
	note(keepcalls.Restarted(a.Root, media || !localRelay)) // they run the installed files (a relay on another host is not noted)
	// A section that is gone: the signalling service no longer uses the sidecar, which is stopped. A failure is no reason to undo the change.
	for _, s := range sides {
		if !s.wanted && s.had {
			if err := s.run(); err != nil {
				log.Printf("cfgstore: %s was not stopped (%s): %v", s.what, s.unit, err)
			}
		}
	}
	return nil
}

// lostSettings is what the sidecar reads of its configuration document: the lost section and the trunks' names and LoST URIs. The rest of the document
// changing is no reason to restart it, and with that to resolve its servers' names again, which would let a failing DNS block an unrelated change.
func lostSettings(document string) string {
	var c config.Config
	if json.Unmarshal([]byte(document), &c) != nil {
		return document
	}
	s := config.Config{LoST: c.LoST}
	// with i3 logging it records its queries under these names
	if l := c.I3Logging; l != nil {
		s.I3Logging = &config.I3Logging{ElementID: l.ElementID, AgencyID: l.AgencyID}
	}
	for _, t := range c.Trunks {
		s.Trunks = append(s.Trunks, config.Trunk{Name: t.Name, LoSTURIs: t.LoSTURIs})
	}
	b, err := json.Marshal(s)
	if err != nil {
		return document
	}
	return string(b)
}

// lostFiles are the generated names of the sidecar's files.
var lostFiles = []string{render.LoSTConfigFile, render.LoSTCAFile, render.LoSTCertificateFile, render.LoSTPrivateKeyFile}

// maxTLSFile bounds a file of a TLS context that is copied.
const maxTLSFile = 1 << 20

// msrpFiles are the generated names of the MSRP relay's files.
var msrpFiles = []string{render.MSRPConfigFile, render.MSRPCertFile, render.MSRPKeyFile}

// addMSRPSFiles adds, for MSRPS, the relay's copies of its certificate and key, and puts the authorities the rendered configuration names into it.
func addMSRPSFiles(root string, c config.Config, files render.Files) error {
	if c.MSRP == nil || !c.MSRP.Secure() {
		return nil
	}
	t := tlsContext(c, c.MSRP.TLSContext)
	if err := copyFiles(root, "the TLS context of the MSRP relay", map[string]string{render.MSRPCertFile: t.CertificateFile, render.MSRPKeyFile: t.PrivateKeyFile}, files); err != nil {
		return err
	}
	doc, err := msrp.Install(files[render.MSRPConfigFile], func(path string) ([]byte, error) {
		got := render.Files{}
		if err := copyFiles(root, "an authority of MSRPS", map[string]string{path: path}, got); err != nil {
			return nil, err
		}
		return []byte(got[path]), nil
	})
	if err != nil {
		return err
	}
	files[render.MSRPConfigFile] = doc
	return nil
}

// siprecFiles are the generated names of the recording service's files.
var siprecFiles = []string{render.SIPRECConfigFile, render.SIPRECCAFile, render.SIPRECCertFile, render.SIPRECKeyFile}

// addSIPRECFiles adds the recording service's copies of the files of its TLS context (a tls transport only).
func addSIPRECFiles(root string, c config.Config, files render.Files) error {
	if c.SIPREC == nil || c.SIPREC.Transport != "tls" {
		return nil
	}
	t := tlsContext(c, c.SIPREC.TLSContext)
	return copyFiles(root, "the TLS context of the recording servers",
		map[string]string{render.SIPRECCAFile: t.CAFile, render.SIPRECCertFile: t.CertificateFile, render.SIPRECKeyFile: t.PrivateKeyFile}, files)
}

// i3Files are the generated names of the logging service's files.
var i3Files = []string{render.I3ConfigFile, render.I3CAFile, render.I3CertificateFile, render.I3PrivateKeyFile, render.I3SigningKeyFile, render.I3SigningCertFile}

// i3Settings is what the logging service reads of its configuration document: the i3_logging section and its TLS context.
func i3Settings(document string) string {
	var c config.Config
	if json.Unmarshal([]byte(document), &c) != nil || c.I3Logging == nil {
		return document
	}
	s := config.Config{I3Logging: c.I3Logging}
	for _, t := range c.TLSContexts {
		if t.Name == c.I3Logging.TLSContext {
			s.TLSContexts = append(s.TLSContexts, t)
		}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return document
	}
	return string(b)
}

// sidecar is a service of its own that reads files of its own, made from the configuration (LoST routing, i3 logging): the apply sets it up when what it
// reads changes, and stops it when its section goes.
type sidecar struct {
	what, unit string
	setup      func(context.Context) error
	doc        string   // the generated name of its configuration
	files      []string // the generated names of its files
	settings   func(string) string
	wanted     bool // the configuration being applied has its section

	had, changed, tried bool
}

// take removes the sidecar's files from the changed ones and notes whether what it reads changed.
func (s *sidecar) take(changed []string, old, files render.Files) []string {
	s.had = old[s.doc] != ""
	return slices.DeleteFunc(slices.Clone(changed), func(f string) bool {
		own := slices.Contains(s.files, f)
		s.changed = s.changed || own && (f != s.doc || s.settings(old[f]) != s.settings(files[f]))
		return own
	})
}

func (s *sidecar) run() error {
	if s.setup == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
	defer cancel()
	return s.setup(ctx)
}

// copyFiles adds to files a sidecar's copies (by generated name) of files of the configuration, read from where it names them under root.
func copyFiles(root, what string, from map[string]string, files render.Files) error {
	for name, path := range from {
		if path == "" {
			continue
		}
		f, err := os.Open(filepath.Join(root, path)) //nolint:gosec // a validated file name in /etc/osbc/tls
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		b, err := io.ReadAll(io.LimitReader(f, maxTLSFile+1))
		_ = f.Close()
		if err != nil || len(b) > maxTLSFile {
			return fmt.Errorf("%s: %s cannot be read or is too large: %w", what, path, err)
		}
		files[name] = string(b)
	}
	return nil
}

// tlsContext is the context of that name, or one with no files.
func tlsContext(c config.Config, name string) config.TLSContext {
	if i := slices.IndexFunc(c.TLSContexts, func(t config.TLSContext) bool { return t.Name == name }); name != "" && i >= 0 {
		return c.TLSContexts[i]
	}
	return config.TLSContext{}
}

// addLoSTTLSFiles adds the sidecar's copies of the files of the TLS context of the LoST servers.
func addLoSTTLSFiles(root string, c config.Config, files render.Files) error {
	if c.LoST == nil {
		return nil
	}
	t := tlsContext(c, c.LoST.TLSContext)
	return copyFiles(root, "the TLS context of the LoST servers",
		map[string]string{render.LoSTCAFile: t.CAFile, render.LoSTCertificateFile: t.CertificateFile, render.LoSTPrivateKeyFile: t.PrivateKeyFile}, files)
}

// addI3Files adds the logging service's copies of the files of its TLS context and of the signing key and certificate.
func addI3Files(root string, c config.Config, files render.Files) error {
	if c.I3Logging == nil {
		return nil
	}
	t, sig := tlsContext(c, c.I3Logging.TLSContext), c.I3Logging.Signing
	return copyFiles(root, "the files of i3 logging", map[string]string{render.I3CAFile: t.CAFile, render.I3CertificateFile: t.CertificateFile,
		render.I3PrivateKeyFile: t.PrivateKeyFile, render.I3SigningKeyFile: sig.Key, render.I3SigningCertFile: sig.Cert}, files)
}

// hostHasLinks checks that the host has what the model of the interfaces names: every link with a role exists and has each of its addresses. The rules
// match on the name of the link and on its addresses and drop the rest, so a model written for another machine would cut it off.
func hostHasLinks(c config.Config) error {
	for _, l := range c.Interfaces {
		if l.Role == "" {
			continue
		}
		dev, err := net.InterfaceByName(l.Name)
		if err != nil {
			return fmt.Errorf("the link %q of the interfaces is not on this host: %w", l.Name, err)
		}
		have, err := dev.Addrs()
		if err != nil {
			return fmt.Errorf("the addresses of the link %q: %w", l.Name, err)
		}
		set := map[netip.Addr]bool{}
		for _, a := range have {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				set[p.Addr()] = true
			}
		}
		for _, a := range l.Addresses {
			if p, err := netip.ParsePrefix(a); err != nil || !set[p.Addr()] {
				return fmt.Errorf("the link %q does not have the address %s of the interfaces", l.Name, a)
			}
		}
	}
	return nil
}
