// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-upgrade-web is the root helper of the upgrade from the web interface (docs/UPGRADE.md): it takes the verify or apply request the management service
// left in its spool, copies the staged image to a directory only root writes, checks that it is the image the request names, mounts the copy read-only
// (nodev, nosuid, noexec) and runs osbc-upgrade on it. It judges nothing about the image: osbc-upgrade checks the release's signature against the keys
// installed on the host. A systemd path unit starts it; the service has no privilege of its own.
//
//	osbc-upgrade-web run -spool DIR -owner USER [-work DIR] [-mountpoint DIR]   (root)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgradeweb"
)

const (
	defaultWork       = "/var/lib/osbc-upgrade-web"
	defaultMountpoint = "/run/osbc-upgrade/medium"
	// mountOptions are what osbc-upgrade requires of a medium: read-only, and no device files, set-user-id programs or programs run from it.
	mountOptions = "loop,ro,nodev,nosuid,noexec"
	// runLimit is the longest an osbc-upgrade run may take: the wait for calls is at most a day, and the install takes minutes.
	runLimit = 25*time.Hour + 50*time.Minute
)

// the programs it runs, by absolute path: nothing is found through PATH
var programs = map[string]string{"mount": "/usr/bin/mount", "umount": "/usr/bin/umount", "osbc-upgrade": "/usr/sbin/osbc-upgrade"}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Geteuid())) }

func run(args []string, stdout, stderr io.Writer, euid int) int {
	usage := func() int {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-upgrade-web run -spool DIR -owner USER [-work DIR] [-mountpoint DIR]")
		return 2
	}
	if len(args) == 0 || args[0] != "run" {
		return usage()
	}
	fs := flag.NewFlagSet("osbc-upgrade-web run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	spool := fs.String("spool", "", "the spool directory of the management service")
	owner := fs.String("owner", "", "the user the management service runs as")
	work := fs.String("work", defaultWork, "the directory (root only) for the helper's copy of the image")
	mp := fs.String("mountpoint", defaultMountpoint, "where the copy is mounted")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *spool == "" || *owner == "" {
		return usage()
	}
	if euid != 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade-web: this is run as root")
		return 1
	}
	u, err := user.Lookup(*owner)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade-web:", err)
		return 1
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade-web: the service user must not be root")
		return 1
	}
	env := upgradeweb.Env{Work: *work, MountPoint: *mp, Owner: uid, Now: time.Now, Mount: mount, Unmount: unmount, Run: upgradeTool(stdout)}
	switch err := upgradeweb.Handle(*spool, env); {
	case err == nil:
		_, _ = fmt.Fprintln(stdout, "osbc-upgrade-web: the request was carried out; its outcome is in the status")
		return 0
	case errors.Is(err, upgradeweb.ErrNoRequest):
		return 0
	default:
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade-web:", err)
		return 1
	}
}

func mount(image, point string) error {
	if err := os.MkdirAll(point, 0o700); err != nil { //nolint:gosec // a directory of root's under /run
		return err
	}
	out, err := exec.CommandContext(context.Background(), programs["mount"], "-t", "iso9660", "-o", mountOptions, "--", image, point).CombinedOutput() //nolint:gosec // fixed program, fixed options, paths of the helper's own
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

func unmount(point string) error {
	out, err := exec.CommandContext(context.Background(), programs["umount"], "--", point).CombinedOutput() //nolint:gosec // fixed program
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// upgradeTool runs osbc-upgrade with a clean environment and tells the journal what it printed.
func upgradeTool(journal io.Writer) func(args []string) (string, error) {
	return func(args []string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), runLimit)
		defer cancel()
		cmd := exec.CommandContext(ctx, programs["osbc-upgrade"], args...) //nolint:gosec // fixed program; the arguments are made by the helper from a validated request
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		out, err := cmd.CombinedOutput()
		_, _ = fmt.Fprintf(journal, "osbc-upgrade-web: osbc-upgrade %s: %s\n", args[0], map[bool]string{true: "ok", false: "failed"}[err == nil])
		return string(out), err
	}
}
