// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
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
)

// restartCommand is how the SBC makes Kamailio read a new configuration. Kamailio does not reload its script while it runs, so this
// restarts the service: calls in progress are dropped. A change that must not cost calls waits for the high-availability roadmap items
// (a rolling change of the standby first).
var restartCommand = []string{"/usr/bin/systemctl", "restart", "kamailio"}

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
}

// NewSystemApplier is a SystemApplier with the real commands.
func NewSystemApplier(root string) *SystemApplier {
	return &SystemApplier{
		Root:    root,
		Check:   func(ctx context.Context) error { return run(ctx, checkCommand(root)) },
		Restart: func(ctx context.Context) error { return run(ctx, restartCommand) },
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
	if len(changed) == 0 {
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
	ctx, cancel = context.WithTimeout(context.Background(), restartTimeout)
	rerr := a.Restart(ctx)
	cancel()
	if rerr != nil {
		err := undo(fmt.Errorf("the service did not restart on the new configuration: %w", rerr))
		{ // bring the service back on what it ran before
			ctx, cancel = context.WithTimeout(context.Background(), restartTimeout)
			if r2 := a.Restart(ctx); r2 != nil {
				err = fmt.Errorf("%w; and it did not restart on the previous files either: %w", err, r2)
			}
			cancel()
		}
		return err
	}
	return nil
}
