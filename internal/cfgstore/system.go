// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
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

// restartMediaCommand makes the media relay read a new configuration (its interfaces are read only when it starts). The sessions it holds
// are lost: calls in progress lose their audio (a Kamailio restart alone leaves the audio running, and loses only the signalling).
var restartMediaCommand = []string{"/usr/bin/systemctl", "restart", "rtpengine"}

// mediaActiveCommand succeeds when the media relay is running.
var mediaActiveCommand = []string{"/usr/bin/systemctl", "is-active", "--quiet", "rtpengine"}

// checkCommand is Kamailio's own syntax check of the installed configuration.
func checkCommand(root string) []string {
	return []string{"/usr/sbin/kamailio", "-c", "-f", filepath.Join(root, "etc/kamailio/kamailio.cfg")}
}

// SystemApplier is the Applier of a real SBC: it renders the configuration, installs the files (all or nothing), runs Kamailio's check,
// and restarts the service. If the check or the restart fails, the files that were installed before are put back (and the service
// restarted on them), so that the SBC runs what it ran before. A configuration that changes no file does not restart anything.
type SystemApplier struct {
	Root string // "/" on the SBC
	// Entitlements says what the license allows; nil means the free edition.
	Entitlements func() license.Entitlements
	Check        func(context.Context) error
	Restart      func(context.Context) error
	// RestartMedia restarts the media relay; it runs, before Restart, when the relay's configuration changed or the relay is not running
	// (MediaDown). Nil does nothing.
	RestartMedia func(context.Context) error
	// MediaDown says whether the media relay is not running. Nil means it is running.
	MediaDown func(context.Context) bool
}

// NewSystemApplier is a SystemApplier with the real commands.
func NewSystemApplier(root string) *SystemApplier {
	return &SystemApplier{
		Root:         root,
		Check:        func(ctx context.Context) error { return run(ctx, checkCommand(root)) },
		Restart:      func(ctx context.Context) error { return run(ctx, restartCommand) },
		RestartMedia: func(ctx context.Context) error { return run(ctx, restartMediaCommand) },
		MediaDown:    func(ctx context.Context) bool { return run(ctx, mediaActiveCommand) != nil },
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

// Apply makes c the configuration the SBC runs, or leaves it running what it ran.
func (a *SystemApplier) Apply(c config.Config) error {
	ent := license.Free()
	if a.Entitlements != nil {
		ent = a.Entitlements()
	}
	files, err := render.KamailioFor(c, ent)
	if err != nil {
		return err
	}
	old, err := deploy.Snapshot(a.Root)
	if err != nil {
		return err
	}
	changed, err := deploy.Install(a.Root, files)
	if err != nil {
		return err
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
	if len(changed) == 0 {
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
	undo := func(why error) error {
		if rerr := deploy.Restore(a.Root, old); rerr != nil {
			return fmt.Errorf("%w; and the previous files could not be put back: %w", why, rerr)
		}
		return why
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	cerr := a.Check(ctx)
	cancel()
	if cerr != nil {
		return undo(fmt.Errorf("the kamailio check refused the configuration: %w", cerr))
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
	restartKamailio := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		defer cancel()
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
		// Back on the previous files: both are tried whatever the first one does, so that a relay that will not start on the old file
		// cannot keep Kamailio (the signalling) down too.
		var errs []error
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
	return nil
}
