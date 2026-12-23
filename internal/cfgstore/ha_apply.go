// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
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
	haDisableCommands = []string{"/usr/bin/systemctl", "disable", "--now", haUnit}

	// The session database of the media relay (docs/HA-REPLICATION.md) runs on a pair only: its unit has a drop-in that needs the HA runtime file, and it is enabled and
	// disabled with the HA service. It is not started before the HA service's file is there, and a failed start (the address of the link is not up yet) is tried again
	// by systemd and by the next apply.
	dbUnit            = "valkey.service"
	dbEnableCommand   = []string{"/usr/bin/systemctl", "enable", "--now", dbUnit}
	dbRestartCommand  = []string{"/usr/bin/systemctl", "restart", dbUnit}
	dbDisableCommands = []string{"/usr/bin/systemctl", "disable", "--now", dbUnit}
)

// ownUUIDFile says what machine this is (the SMBIOS system UUID; only root can read it, and the applier is root).
const ownUUIDFile = "sys/class/dmi/id/product_uuid"

// checkFenceTarget refuses a fence that names this very machine: the node would power itself off instead of its peer. A machine that does not say what it is is not
// checked, and that the fence names another one is no proof that it names the peer (docs/OPERATIONS.md has the test).
func (a *SystemApplier) checkFenceTarget(c config.Config) error {
	if c.HA == nil || c.HA.Fence == nil {
		return nil
	}
	b, _, err := readRuntimeFile(filepath.Join(a.Root, ownUUIDFile))
	if err != nil {
		return nil //nolint:nilerr // not known
	}
	own, err := filesweb.ParseSystemUUID(string(b))
	if err != nil {
		return nil //nolint:nilerr // not known
	}
	field, id := "ha.fence.system_uuid", c.HA.Fence.SystemUUID
	if id == "" {
		field, id = "ha.fence.system_guid", c.HA.Fence.SystemGUID
	}
	if id = strings.ToLower(id); id == own || id == turnedUUID(own) {
		return fmt.Errorf("%s is this node itself: the fence must name the machine of the other node, or this node powers itself off when it has to take over. Read the value on the other node (if both show the same one, the two machines have the same UUID: give one of them another)", field)
	}
	return nil
}

// turnedUUID is the same UUID with the bytes of its first three fields the other way round, as some BMCs print it.
func turnedUUID(u string) string {
	turn := func(s string) (out string) {
		for i := len(s); i >= 2; i -= 2 {
			out += s[i-2 : i]
		}
		return out
	}
	return turn(u[:8]) + "-" + turn(u[9:13]) + "-" + turn(u[14:18]) + u[18:]
}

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
	case "disable":
		return run(ctx, haDisableCommands)
	}
	return fmt.Errorf("unknown action %q of the HA service", action)
}

// syncHA makes the file the HA service reads what the configuration says: the runtime of the node when it has an ha section, no file when it has none, and
// starts or stops the service. A service that runs is not restarted for a change of its file: it watches the file and starts again when that is safe. The configuration is live: nothing here fails the apply, a message goes to the log.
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
		// a database that will not stop is told and does not keep the file (the HA service is already stopped), and its marker stays: if the pair comes back while
		// that database still runs on the old file, the marker is what tells that it must be restarted
		if service("database-disable") == nil {
			_ = os.Remove(filepath.Join(a.Root, databaseMarker))
		}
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
	// the service is made sure of every time (enable --now is idempotent), so that a start that failed is tried again by the next apply. One that runs is not
	// restarted for a change of the file: a restart of the active node hands the role to a standby that does not have this configuration yet (it is offered only
	// once this apply is done), and the standby, active, would send the old one back. The service takes the change by itself (internal/ha/settings.go)
	if service("enable") != nil {
		return
	}
	// the database after the HA service: a start that stalls must not use the time a hand-over needs, and its failure (the address of the link is not up yet) is told
	// and does not keep the HA service from the change
	_ = service("database-enable")
	// the database reads its file when it starts: another file (the password, the address it is bound to) is in effect only after a restart. What it last started
	// on is noted (a hash of the file) once the restart worked (a first start is noted as it is), so that a restart that could not be done in the apply that changed the file (the service did not
	// enable, the file of the runtime could not be written) is still done by the next one; a file that is the one it started on leaves it alone, because a
	// restart empties the sessions the peer's relay keeps there
	a.restartDatabaseIfFileChanged(hadOld, service, logf)
}

// databaseMarker is where the hash of the file the database last started on is kept (the state folder of the helper, which only root writes).
const databaseMarker = "var/lib/osbc-apply/valkey.conf.sha256"

// restartDatabaseIfFileChanged restarts the database when the installed file is not the one it started on, and notes the file it started on. Without a note
// (the marker is missing) a pair that was already set up is restarted once (an upgrade: the database runs on a file from before this note, or an earlier apply never
// got as far as the database), and a pair that is being set up now is only noted: "database-enable" has started the database on the file as it is. A marker that is
// there, for a pair being set up again, means that the database of the earlier pair may still be running on its old file (its stop failed): it is restarted.
func (a *SystemApplier) restartDatabaseIfFileChanged(hadOld bool, service func(string) error, logf func(string, ...any)) {
	b, exists, err := readRuntimeFile(filepath.Join(a.Root, "etc/valkey/valkey.conf")) // the installed file: a regular file, never a link, read up to a limit
	if err != nil {
		logf("the file of the database could not be read, so whether it needs a restart is not known: %v", err)
		return
	}
	if !exists {
		return
	}
	sum := sha256.Sum256(b)
	now := hex.EncodeToString(sum[:])
	marker := filepath.Join(a.Root, databaseMarker)
	// a marker that is not a regular file (a link, a pipe) or cannot be read is as good as none: it is replaced below
	had, noted, merr := readRuntimeFile(marker)
	noted = noted && merr == nil
	if noted && string(had) == now {
		return
	}
	// a place to note it must be there before the restart: a database restarted by every apply, because the note cannot be kept, would never keep its sessions
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		logf("the database's marker could not be made, so it is not restarted: %v", err)
		return
	}
	probe, err := os.CreateTemp(filepath.Dir(marker), ".osbc-probe-*")
	if err != nil {
		logf("the database's marker cannot be written, so it is not restarted: %v", err)
		return
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	if noted || hadOld {
		if service("database-restart") != nil {
			return // not noted: the next apply tries again
		}
		logf("the session database was started again and is empty: calls that are up now lose their media if this node takes over. Let them end before a switchover")
	}
	if err := writeRuntimeFile(filepath.Dir(marker), marker, []byte(now)); err != nil { // a new file renamed over the old one, never written through a link
		logf("the database's marker could not be written: %v", err)
	}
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
