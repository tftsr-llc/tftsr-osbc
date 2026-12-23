// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-files is the root helper that puts the certificate, key and credential files the web interface uploads where the services read them
// (docs/GUI.md, "Files"): it takes the request the management service left in its spool, checks that the file is what its name says, writes it into
// /etc/osbc/tls or /etc/osbc-ha with the owner and mode of that folder, and answers. It also lists those folders and reads the system GUID of this
// node's BMC. A systemd path unit starts it; the service has no privilege of its own.
//
//	osbc-files run -spool DIR -owner USER [-tls DIR] [-ha DIR] [-channels DIR] [-capture DIR] [-sso DIR] [-snmp DIR]   (root)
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
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Geteuid())) }

func run(args []string, stdout, stderr io.Writer, euid int) int {
	usage := func() int {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-files run -spool DIR -owner USER [-tls DIR] [-ha DIR] [-channels DIR] [-capture DIR] [-sso DIR] [-snmp DIR] [-tls-profile FILE] [-net]")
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
	profile := fs.String("tls-profile", "/etc/kamailio/tls.cfg", "the TLS profile of the signalling service, which names the certificates and keys in use")
	capture := fs.String("capture", "/etc/osbc-capture", "the folder of the passwords of the capture receivers")
	snmp := fs.String("snmp", "/etc/osbc-snmp-keys", "the folder of the passwords of the users of the SNMPv3 agent")
	ipmiUser := fs.String("ipmi-user", "osbc-ha", "with -net: the unprivileged user ipmitool runs as")
	netOnly := fs.Bool("net", false, "the helper that reads a BMC over the network (the one operation it takes; it has the network, the other has none)")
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
	var cred *syscall.Credential
	if *netOnly { // ipmitool talks to a host of the network: it runs as an unprivileged user, never as root (the helper reads the password as root)
		cu, err := user.Lookup(*ipmiUser)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-files: no such user:", *ipmiUser)
			return 1
		}
		cuid, e1 := strconv.Atoi(cu.Uid)
		cgid, e2 := strconv.Atoi(cu.Gid)
		if e1 != nil || e2 != nil || cuid == 0 {
			_, _ = fmt.Fprintln(stderr, "osbc-files: the user of ipmitool must not be root")
			return 1
		}
		cred = &syscall.Credential{Uid: uint32(cuid), Gid: uint32(cgid), NoSetGroups: false} //nolint:gosec // a user id read from the system
	}
	env := helperEnv(uid, *netOnly, dirs{tls: *tls, ha: *ha, channels: *channels, sso: *sso, capture: *capture, snmp: *snmp, profile: *profile}, cred)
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

type dirs struct{ tls, ha, channels, sso, capture, snmp, profile string }

// helperEnv is what the helper uses of the host. The ordinary helper has no network (its unit says so) and writes the folders; the network one (-net) takes
// one operation, the read of a BMC's GUID with a credential of the HA folder, and can reach nothing else.
func helperEnv(owner int, netOnly bool, d dirs, ipmiCred *syscall.Credential) filesweb.Env {
	if netOnly {
		return filesweb.Env{Owner: owner, Areas: map[string]string{filesweb.AreaHA: d.ha}, Ops: map[string]bool{filesweb.OpGUIDNet: true},
			GUIDNet: func(argv []string, pw string) (string, error) { return runIPMINet(ipmitoolPath, argv, pw, ipmiCred) }, Now: time.Now}
	}
	return filesweb.Env{Owner: owner, Areas: map[string]string{filesweb.AreaTLS: d.tls, filesweb.AreaHA: d.ha, filesweb.AreaChannels: d.channels, filesweb.AreaCapture: d.capture, filesweb.AreaSSO: d.sso, filesweb.AreaSNMP: d.snmp},
		TLSConfig: d.profile, GUID: bmcGUID, SystemUUID: func() (string, error) { return readSystemUUID(dmiProductUUID) }, Restart: restartAPI, Now: time.Now}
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

// bmcGUID asks this node's BMC for its system GUID.
func bmcGUID() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/ipmitool", "mc", "guid").CombinedOutput() //nolint:gosec // fixed program and arguments
	if err != nil {
		return "", filesweb.ErrNoLocalBMC
	}
	return filesweb.ParseGUID(string(out))
}

// ipmitoolPath is the program that reads a BMC; the arguments after its name are made by filesweb from checked values.
const ipmitoolPath = "/usr/bin/ipmitool"

// maxIPMIOut is the most of the standard output of ipmitool that is kept.
const maxIPMIOut = 64 << 10

// capBuf keeps the first max bytes written to it.
type capBuf struct {
	b   []byte
	max int
}

func (c *capBuf) Write(p []byte) (int, error) {
	if room := c.max - len(c.b); room > 0 {
		c.b = append(c.b, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// runIPMINet runs prog with argv[1:], with the password in the environment of that one process (IPMI_PASSWORD, read with -E) and nothing else of the helper's
// environment, for at most 15 seconds, and returns what it wrote on its standard output (capped). An error carries the first part of its standard error, never the password.
func runIPMINet(prog string, argv []string, password string, cred *syscall.Credential) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, argv[1:]...) //nolint:gosec // a fixed program; the arguments are made by filesweb from checked values
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "IPMI_PASSWORD=" + password}
	cmd.WaitDelay = time.Second
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	out, errb := &capBuf{max: maxIPMIOut}, &capBuf{max: 4096}
	cmd.Stdout, cmd.Stderr = out, errb
	if err := cmd.Run(); err != nil {
		msg := strings.ReplaceAll(strings.TrimSpace(string(errb.b)), password, "***") // before the cut: a half of the password at the cut would stay
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return "", fmt.Errorf("ipmitool failed: %s", msg)
	}
	return string(out.b), nil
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
