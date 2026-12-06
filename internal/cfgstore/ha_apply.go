// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// haFolder is the folder of the file the HA service reads: root's, closed to others (tmpfiles: root:osbc-ha, 0750), so that the applier, which runs as root, never
// writes into a folder that the unprivileged service owns. The key and the credentials of the peer's BMC are in the service's own folder, /etc/osbc-ha, which
// the applier does not touch. The file is root's and the service refuses one that others can write.
const (
	haFolder       = "etc/osbc-ha-runtime"
	haRuntimeName  = "runtime.json"
	haServiceTime  = 150 * time.Second // a stop of the active node is a hand-over, and systemd gives the unit up to 130 s
	maxRuntimeRead = 64 << 10
)

var (
	haUnit            = "osbc-ha.service"
	haEnableCommand   = []string{"/usr/bin/systemctl", "enable", "--now", haUnit}
	haEnableOnly      = []string{"/usr/bin/systemctl", "enable", haUnit}
	haRestartCommand  = []string{"/usr/bin/systemctl", "restart", haUnit}
	haDisableCommands = []string{"/usr/bin/systemctl", "disable", "--now", haUnit}

	// The session database of the media relay (docs/HA-REPLICATION.md) runs on a pair only: its unit has a drop-in that needs the HA runtime file, and it is enabled and
	// disabled with the HA service. It is not started before the HA service's file is there, and a failed start (the address of the link is not up yet) is tried again
	// by systemd and by the next apply.
	dbUnit            = "valkey.service"
	dbEnableCommand   = []string{"/usr/bin/systemctl", "enable", "--now", dbUnit}
	dbRestartCommand  = []string{"/usr/bin/systemctl", "restart", dbUnit}
	dbDisableCommands = []string{"/usr/bin/systemctl", "disable", "--now", dbUnit}
)

// haService runs the commands of an action of the HA service.
func haService(ctx context.Context, action string) error {
	switch action {
	case "enable":
		return run(ctx, haEnableCommand)
	case "database-enable":
		return run(ctx, dbEnableCommand)
	case "database-disable":
		return run(ctx, dbDisableCommands)
	case "database-restart":
		return run(ctx, dbRestartCommand)
	case "restart":
		if err := run(ctx, haEnableOnly); err != nil { // idempotent: a file that was written when the enable failed is enabled by the next change
			return err
		}
		return run(ctx, haRestartCommand)
	case "disable":
		return run(ctx, haDisableCommands)
	}
	return fmt.Errorf("unknown action %q of the HA service", action)
}

// syncHA makes the file the HA service reads what the configuration says: the runtime of the node when it has an ha section, no file when it has none, and
// starts, restarts or stops the service when that changes. The configuration is live: nothing here fails the apply, a message goes to the log.
func (a *SystemApplier) syncHA(c config.Config) {
	dir := filepath.Join(a.Root, haFolder)
	path := filepath.Join(dir, haRuntimeName)
	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "osbc-apply: the HA service: "+format+"\n", args...)
	}
	di, err := os.Lstat(dir)
	if err != nil || !di.IsDir() { // no folder (not an SBC image, or not made yet), or one that is a link: root does not write there
		if c.HA != nil {
			logf("%s is not a folder: the file of the service is not written", dir)
		}
		return
	}
	old, hadOld, err := readRuntimeFile(path)
	if err != nil {
		logf("%v", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), haServiceTime)
	defer cancel()
	service := func(action string) error {
		if a.HAService == nil {
			return nil
		}
		if err := a.HAService(ctx, action); err != nil {
			logf("%s: %v", action, err)
			return err
		}
		return nil
	}
	if c.HA == nil {
		if !hadOld {
			return
		}
		// the service stops first (a planned stop: the active node hands over, on the file it has), and the file goes only when it has: a stop that failed
		// leaves the file, so that the next apply tries again
		if service("disable") != nil {
			return
		}
		_ = service("database-disable") // a database that will not stop is told and does not keep the file: the HA service is already stopped
		if err := os.Remove(path); err != nil {
			logf("the file could not be removed: %v", err)
		}
		return
	}
	rt, err := ha.RuntimeFrom(c)
	if err != nil {
		logf("%v", err)
		return
	}
	b, err := rt.Marshal()
	if err != nil {
		logf("%v", err)
		return
	}
	changed := !hadOld || !bytes.Equal(old, b)
	if changed {
		if err := writeRuntimeFile(dir, path, b); err != nil {
			logf("the file could not be written: %v", err)
			return
		}
	}
	// the service is made sure of every time (enable --now is idempotent), so that a start that failed is tried again by the next apply; a change of the file
	// of a service that had one restarts it (on the active node that is a hand-over)
	if service("enable") != nil {
		return
	}
	if changed && hadOld {
		_ = service("restart")
	}
	// the database after the HA service: a start that stalls must not use the time a hand-over needs, and its failure (the address of the link is not up yet) is told
	// and does not keep the HA service from the change
	_ = service("database-enable")
	if changed && hadOld && linkAddressChanged(old, rt) { // the database is bound to that address
		_ = service("database-restart")
	}
}

// linkAddressChanged says whether the runtime in old (as it was written) has another address of this node on the HA link than rt. A file that cannot be read says yes.
func linkAddressChanged(old []byte, rt ha.Runtime) bool {
	var o struct {
		Link struct {
			Local string `json:"local"`
		} `json:"link"`
	}
	if err := json.Unmarshal(old, &o); err != nil {
		return true
	}
	return o.Link.Local != rt.Link.Local.String()
}

// readRuntimeFile reads the file the service reads. A path that is a link or not a regular file is an error (root must not write through it).
func readRuntimeFile(path string) ([]byte, bool, error) {
	// opened without following a link and without waiting for a writer (a pipe), and checked as the open file
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a path of the applier's own folder
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w: left alone", path, err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file: left alone", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRuntimeRead+1))
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

// writeRuntimeFile replaces the file whole: a temporary file in the folder, made readable by the service (mode 0644, owned by the applier), synced, renamed.
func writeRuntimeFile(dir, path string, b []byte) error {
	tmp, err := os.CreateTemp(dir, ".runtime-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil { //nolint:gosec // read by the service's user; nobody but the owner writes it
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
