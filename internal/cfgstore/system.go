// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostnet"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

const (
	checkTimeout   = 30 * time.Second
	restartTimeout = 90 * time.Second
	maxOutput      = 2048
	// mediaProbeTimeout bounds the question whether the relay runs.
	mediaProbeTimeout = 10 * time.Second
)

// restartCommand is how the SBC makes Kamailio read a new configuration. Kamailio does not reload its script while it runs, so this
// restarts the service: calls in progress are dropped. A change that must not cost calls waits for the high-availability roadmap items
// (a rolling change of the standby first).
var restartCommand = []string{"/usr/bin/systemctl", "restart", "kamailio"}

// reloadCommand makes Kamailio read its TLS profile again (the unit's ExecReload runs `kamcmd tls.reload`, with the rights the helper has not): calls in
// progress go on (and a service that is not running is started). Used when the profile is the only file that changed and the apply is a Reapply (a
// revocation list that arrives or ends): a reload leaves the connections that are up on the context they were made with, which is no way to take trust away
// from a peer the operator has just changed.
var reloadCommand = []string{"/usr/bin/systemctl", "reload-or-restart", "kamailio"}

// restartMediaCommand makes the media relay read a new configuration (its interfaces are read only when it starts). The sessions it holds
// are lost: calls in progress lose their audio (a Kamailio restart alone leaves the audio running, and loses only the signalling).
var restartMediaCommand = []string{"/usr/bin/systemctl", "restart", "rtpengine"}

// restartJournalCommand starts the unit that checks the number the apply installed, makes the drop-in of journald from it and restarts journald (journald does
// not read its drop-ins again on SIGHUP, which only rotates the files). Lowering the retention deletes the older entries at that restart. The helper does not
// write the drop-in itself: what it writes is a number.
var restartJournalCommand = []string{"/usr/bin/systemctl", "start", "osbc-journal-retention.service"}

// lostSetupCommand runs the unit that makes the LoST sidecar what its installed configuration says (packaging/sbc/osbc-lost-setup): the helper has no
// network to resolve the servers' names with and does not write unit drop-ins.
var lostSetupCommand = []string{"/usr/bin/systemctl", "restart", "osbc-lost-setup.service"}

// mediaActiveCommand succeeds when the media relay is running.
var mediaActiveCommand = []string{"/usr/bin/systemctl", "is-active", "--quiet", "rtpengine"}

// checkCommand is Kamailio's own syntax check of the installed configuration.
func checkCommand(root string) []string {
	return []string{"/usr/sbin/kamailio", "-M", strconv.Itoa(config.PrivateMemoryMB), "-c", "-f", filepath.Join(root, "etc/kamailio/kamailio.cfg")}
}

// The firewall of the network interface roles (docs/NETWORK.md). The rules belong to the unit osbc-firewall.service, which checks them (nft -c) and
// loads them (nft reads one file as one transaction, so it takes all of the rules or none) and removes our table when it stops. The helper only
// asks systemd, so it needs no capability of its own. The SBC owns the table "inet osbc" and nothing else.
var (
	firewallLoadCommand   = []string{"/usr/bin/systemctl", "reload-or-restart", "osbc-firewall.service"}
	firewallUnloadCommand = []string{"/usr/bin/systemctl", "stop", "osbc-firewall.service"}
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
	// Reload makes the running service read its TLS profile again; it is used instead of Restart when that is the only file of the service that changed.
	// Nil means a restart.
	Reload func(context.Context) error
	// RestartMedia restarts the media relay; it runs, before Restart, when the relay's configuration changed or the relay is not running
	// (MediaDown). Nil does nothing.
	RestartMedia func(context.Context) error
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
	// HAService starts ("enable"), restarts ("restart") or stops and disables ("disable") the HA service of the node (osbc-ha) when the file it reads, which
	// this applier writes into /etc/osbc-ha, appears, changes or goes. It runs after the configuration is live and cannot fail the apply: the signalling is what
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

	journalFailed atomic.Bool
}

// TakeJournalRestartFailed says whether the last apply installed a change of the retention of the journal that journald did not take, and forgets it. The
// audit record of the change carries it (journal_restart=failed): the operator must know that the old retention still runs.
func (a *SystemApplier) TakeJournalRestartFailed() bool { return a.journalFailed.Swap(false) }

// NewSystemApplier is a SystemApplier with the real commands.
func NewSystemApplier(root string) *SystemApplier {
	return &SystemApplier{
		Root:         root,
		Check:        func(ctx context.Context) error { return run(ctx, checkCommand(root)) },
		Restart:      func(ctx context.Context) error { return run(ctx, restartCommand) },
		Reload:       func(ctx context.Context) error { return run(ctx, reloadCommand) },
		RestartMedia: func(ctx context.Context) error { return run(ctx, restartMediaCommand) },
		MediaDown:    func(ctx context.Context) bool { return run(ctx, mediaActiveCommand) != nil },

		FirewallHostCheck: hostHasLinks,
		FirewallLoad:      func(ctx context.Context) error { return run(ctx, firewallLoadCommand) },
		FirewallUnload:    func(ctx context.Context) error { return run(ctx, firewallUnloadCommand) },
		HAService:         haService,
		RestartJournal:    func(ctx context.Context) error { return run(ctx, restartJournalCommand) },
		LoSTSetup:         func(ctx context.Context) error { return run(ctx, lostSetupCommand) },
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
func (a *SystemApplier) Apply(c config.Config) error { return a.applyOnce(c, false) }

// Reapply makes the configuration live again as it is, because what it renders to changed (the revocation lists): a change of the TLS profile alone is then a
// reload of the signalling service and not a restart.
func (a *SystemApplier) Reapply(c config.Config) error { return a.applyOnce(c, true) }

func (a *SystemApplier) applyOnce(c config.Config, reloadOK bool) error {
	netPending := false
	err := a.apply(c, &netPending, reloadOK)
	if err != nil && netPending {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		defer cancel()
		if rerr := a.Network.Revert(ctx); rerr != nil {
			err = fmt.Errorf("%w; and the host's network could not be put back: %w", err, rerr)
		}
	}
	return err
}

// pairLockWait is how long an apply of a pair waits for a quiesce command that is running.
const pairLockWait = 30 * time.Second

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

func (a *SystemApplier) apply(c config.Config, netPending *bool, reloadOK bool) error {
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
	err := a.applyWith(c, rt, netPending, reloadOK)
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
func (a *SystemApplier) applyWith(c config.Config, rt render.Runtime, netPending *bool, reloadOK bool) error {
	var journal bool
	a.journalFailed.Store(false)
	err := a.applyFiles(c, rt, netPending, reloadOK, &journal)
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

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// applyFiles is the rest of applyWith; journal is set when the drop-in of journald was installed, changed or removed.
func (a *SystemApplier) applyFiles(c config.Config, rt render.Runtime, netPending *bool, reloadOK bool, journal *bool) error {
	ent := license.Free()
	if a.Entitlements != nil {
		ent = a.Entitlements()
	}
	files, err := render.KamailioWith(c, ent, rt)
	if err != nil {
		return err
	}
	if err := addLoSTTLSFiles(a.Root, c, files); err != nil {
		return err
	}
	// also for a configuration with no interfaces: a change of the network that waits for its confirmation is undone by it (the revert of a commit
	// that was made on a configuration with none), and with nothing waiting the host is left alone
	if a.Network != nil {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		p, err := a.Network.Apply(ctx, c.NetworkLinks(), Digest(c))
		cancel()
		if err != nil {
			return err
		}
		*netPending = p.Tag != ""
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
	// the file of the retention is not one of the services: it does not make them restart. It is in the snapshot, so a failure after this point puts it back
	// with the others (journald is told only when everything succeeded, so it never saw the new value)
	if i := slices.Index(changed, journalFile); i >= 0 {
		*journal = true
		changed = slices.Delete(slices.Clone(changed), i, i+1)
	}
	// The sidecar's files are not the signalling service's or the relay's: a change of them alone drops no call.
	lostChanged := false
	changed = slices.DeleteFunc(slices.Clone(changed), func(f string) bool {
		own := slices.Contains(lostFiles, f)
		lostChanged = lostChanged || own && (f != render.LoSTConfigFile || lostSettings(old[f]) != lostSettings(files[f]))
		return own
	})
	hadLoST := old[render.LoSTConfigFile] != ""
	lostSetup := func() error {
		if a.LoSTSetup == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		defer cancel()
		return a.LoSTSetup(ctx)
	}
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
	undone := false // the previous files are back: only then are the previous rules those of the file on disk
	undo := func(why error) error {
		if rerr := deploy.Restore(a.Root, old); rerr != nil {
			return fmt.Errorf("%w; and the previous files could not be put back: %w", why, rerr)
		}
		undone = true
		return why
	}
	// lostFailed puts the previous files back after a failed set-up of the sidecar, and sets it up on them.
	lostFailed := func(why error) error {
		err := undo(fmt.Errorf("the LoST sidecar was not set up: %w", why))
		if undone {
			if e := lostSetup(); e != nil {
				err = fmt.Errorf("%w; and not on the previous files either: %w", err, e)
			}
		}
		return err
	}
	// alone: nothing else changes with it, so there is no restart it has to come before
	if lostChanged && (len(changed) == 0 || len(changed) == 1 && changed[0] == "osbc.nft") {
		if err := lostSetup(); err != nil {
			return lostFailed(err)
		}
	}
	if len(changed) == 0 {
		// The rules are loaded again: the file is the one that was loaded (nft takes it as one transaction, so this is harmless), and it puts the
		// rules back after something flushed the ruleset or the helper stopped between installing the file and loading it.
		if fwNow {
			if err := fwCmd(a.FirewallLoad); err != nil {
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
			return fwCmd(a.FirewallLoad)
		}
		return fwCmd(a.FirewallUnload)
	}
	if len(changed) == 1 && fwChanged {
		if err := loadFirewall(); err != nil {
			return undo(fmt.Errorf("the firewall rules did not load: %w", err))
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	cerr := a.Check(ctx)
	cancel()
	if cerr != nil {
		return undo(fmt.Errorf("the kamailio check refused the configuration: %w", cerr))
	}
	// firewallBack puts the firewall as it was before this change: the old file is installed again by undo, so the old rules load from it (and when
	// the files could not be put back, the file on disk is the new one and loading it would say the opposite of what happened).
	firewallBack := func() error {
		if !fwChanged || !undone {
			return nil
		}
		if fwBefore {
			return fwCmd(a.FirewallLoad)
		}
		return fwCmd(a.FirewallUnload)
	}
	if err := loadFirewall(); err != nil {
		return undo(fmt.Errorf("the firewall rules did not load: %w", err))
	}
	// Before the restart: the signalling service must not call a port nobody holds.
	if c.LoST != nil && lostChanged {
		if err := lostSetup(); err != nil {
			err = lostFailed(err)
			if e := firewallBack(); e != nil {
				err = fmt.Errorf("%w; and the previous firewall rules did not load again: %w", err, e)
			}
			return err
		}
	}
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
	// the TLS profile alone changed (and the rules, which the service does not read): a load of the profile, not a restart that drops every call
	onlyTLS := reloadOK && a.Reload != nil && !media && slices.Contains(changed, "tls.cfg")
	for _, f := range changed {
		if f != "tls.cfg" && f != "osbc.nft" {
			onlyTLS = false
		}
	}
	restartKamailio := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		defer cancel()
		if onlyTLS {
			return a.Reload(ctx)
		}
		return a.Restart(ctx)
	}
	// Forward: the relay first, and Kamailio (which probes the relay as it starts) only if the relay came up.
	var rerr error
	kamailioTried := false
	if media {
		if rerr = restartMedia(); rerr != nil && mediaDownOnly {
			fmt.Fprintln(os.Stderr, "osbc-apply:", rerr, "(the relay was down before this change; the change goes on)")
			rerr, media = nil, false
		}
	}
	if rerr == nil {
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
		var errs []error
		if lostChanged && undone {
			if e := lostSetup(); e != nil {
				errs = append(errs, e)
			}
		}
		if media && !mediaDownOnly { // a relay whose file did not change is not restarted again
			if e := restartMedia(); e != nil {
				errs = append(errs, e)
			}
		}
		if kamailioTried { // never restarted on the way forward: it still runs what it ran
			if e := restartKamailio(); e != nil {
				errs = append(errs, e)
			}
		}
		if len(errs) > 0 {
			err = fmt.Errorf("%w; and they did not restart on the previous files either: %w", err, errors.Join(errs...))
		}
		return err
	}
	// LoST routing is gone: the signalling service no longer calls the sidecar, which is stopped. A failure is no reason to undo the change.
	if c.LoST == nil && hadLoST {
		if err := lostSetup(); err != nil {
			log.Printf("cfgstore: the LoST sidecar was not stopped (osbc-lost-setup.service): %v", err)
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

// addLoSTTLSFiles adds to files the sidecar's copies of the files of the TLS context of the LoST servers, read from where the configuration names them
// under root.
func addLoSTTLSFiles(root string, c config.Config, files render.Files) error {
	if c.LoST == nil || c.LoST.TLSContext == "" {
		return nil
	}
	i := slices.IndexFunc(c.TLSContexts, func(t config.TLSContext) bool { return t.Name == c.LoST.TLSContext })
	if i < 0 {
		return nil // Validate has refused it
	}
	t := c.TLSContexts[i]
	for name, path := range map[string]string{render.LoSTCAFile: t.CAFile, render.LoSTCertificateFile: t.CertificateFile, render.LoSTPrivateKeyFile: t.PrivateKeyFile} {
		if path == "" {
			continue
		}
		f, err := os.Open(filepath.Join(root, path)) //nolint:gosec // a validated file name in /etc/osbc/tls
		if err != nil {
			return fmt.Errorf("the TLS context of the LoST servers: %w", err)
		}
		b, err := io.ReadAll(io.LimitReader(f, maxTLSFile+1))
		_ = f.Close()
		if err != nil || len(b) > maxTLSFile {
			return fmt.Errorf("the TLS context of the LoST servers: %s cannot be read or is too large: %w", path, err)
		}
		files[name] = string(b)
	}
	return nil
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
