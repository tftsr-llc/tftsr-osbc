// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-files is the root helper that puts the certificate, key and credential files the web interface uploads where the services read them
// (docs/GUI.md, "Files"): it takes the request the management service left in its spool, checks that the file is what its name says, writes it into
// /etc/osbc/tls or /etc/osbc-ha with the owner and mode of that folder, and answers. It also lists those folders and reads the system GUID of this
// node's BMC. A systemd path unit starts it; the service has no privilege of its own.
//
//	osbc-files run -spool DIR -owner USER [-tls DIR] [-ha DIR] [-channels DIR] [-capture DIR] [-sso DIR]   (root)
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
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Geteuid())) }

func run(args []string, stdout, stderr io.Writer, euid int) int {
	usage := func() int {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-files run -spool DIR -owner USER [-tls DIR] [-ha DIR] [-channels DIR] [-capture DIR] [-sso DIR]")
		return 2
	}
	if len(args) == 0 || args[0] != "run" {
		return usage()
	}
	fs := flag.NewFlagSet("osbc-files run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	spool := fs.String("spool", "", "the spool directory of the management service")
	owner := fs.String("owner", "", "the user the management service runs as")
	tls := fs.String("tls", "/etc/osbc/tls", "the folder of the TLS files")
	ha := fs.String("ha", "/etc/osbc-ha", "the folder of the credentials of the peer's BMC")
	channels := fs.String("channels", "/etc/osbc-api", "the folder of the channels file and the files its channels read")
	sso := fs.String("sso", "/etc/osbc-api/sso", "the folder of the files the single sign-on settings name")
	capture := fs.String("capture", "/etc/osbc-capture", "the folder of the passwords of the capture receivers")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *spool == "" || *owner == "" {
		return usage()
	}
	if euid != 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-files: this is run as root")
		return 1
	}
	u, err := user.Lookup(*owner)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-files: no such user:", *owner)
		return 1
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid == 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-files: the service user must not be root")
		return 1
	}
	env := filesweb.Env{Owner: uid, Areas: map[string]string{filesweb.AreaTLS: *tls, filesweb.AreaHA: *ha, filesweb.AreaChannels: *channels, filesweb.AreaCapture: *capture, filesweb.AreaSSO: *sso}, GUID: bmcGUID, SystemUUID: func() (string, error) { return readSystemUUID(dmiProductUUID) }, Restart: restartAPI, Now: time.Now}
	err = filesweb.Handle(*spool, env)
	switch {
	case err == nil:
		_, _ = fmt.Fprintln(stdout, "osbc-files: the request was answered")
		return 0
	case errors.Is(err, filesweb.ErrNoRequest):
		_, _ = fmt.Fprintln(stdout, "osbc-files: nothing to do")
		return 0
	default:
		_, _ = fmt.Fprintln(stderr, "osbc-files:", err)
		return 1
	}
}

// dmiProductUUID is where the kernel shows the SMBIOS system UUID (readable by root only).
const dmiProductUUID = "/sys/class/dmi/id/product_uuid"

// readSystemUUID reads the SMBIOS system UUID of this host from path (a plain file, not a link) and checks it is one canonical UUID.
func readSystemUUID(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the fixed sysfs file, or a test's own
	if err != nil {
		return "", errors.New("this host does not show a system UUID")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 128))
	if err != nil {
		return "", errors.New("this host does not show a system UUID")
	}
	return filesweb.ParseSystemUUID(string(b))
}

// errNoBMC is what the operator reads when the BMC does not answer: a virtual machine has none, and its fence is the redfish or the proxmox method.
var errNoBMC = errors.New("this host has no BMC that answers (ipmitool mc guid failed): a virtual machine has no BMC: use the redfish method")

// bmcGUID asks this node's BMC for its system GUID.
func bmcGUID() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/ipmitool", "mc", "guid").CombinedOutput() //nolint:gosec // fixed program and arguments
	if err != nil {
		return "", errNoBMC
	}
	return filesweb.ParseGUID(string(out))
}

// restartAPI restarts the management service, without waiting for it: the helper has to write its answer, which the service reads when it is back.
func restartAPI() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "restart", "--no-block", "osbc-api.service").Run(); err != nil { //nolint:gosec // fixed program and arguments
		return errors.New("the management service could not be restarted")
	}
	return nil
}
