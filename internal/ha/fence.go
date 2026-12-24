// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// fenceChecks is how many times the power status is read after the power off before the fence is called failed, and fencePause the time between the reads.
// A server can take many seconds to go off after its controller took the order, and a fence that is given up too soon leaves the pair with no active
// node for longer: the reads go on for most of the time of the fence.
const (
	fenceChecks      = 30
	fencePause       = time.Second
	fenceCommandTime = 10 * time.Second
	fenceTotalTime   = 45 * time.Second
)

var (
	fenceUser = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$`)
	guidRe    = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

// Fencer powers the peer off through its BMC (IPMI over the network) before the standby takes over. It first checks that the BMC is the peer's: the system GUID
// it reports must be the one pinned in the configuration, because a BMC that is not the peer's (a typo, a spare server, a reassigned address) that says "off" would
// put two nodes in charge. The fence then succeeds only when the power status read back says the chassis is off: a power off that the BMC accepted is not enough.
// The session uses cipher suite 17 (or 3 when the configuration says so, for a BMC that cannot do 17) (the BMC proves it knows the password and every reply is checked) and the operator privilege. The password is in a file that only
// the service can read; the file is opened once and checked as the open file, so it cannot be swapped after the check, and its content reaches ipmitool in the
// environment of that one process (IPMI_PASSWORD, option -E), so it is never on a command line. (ipmitool refuses /dev/fd/N as its password file: it looks at the
// link, not at the file it points to.)
type Fencer struct {
	Address         netip.Addr
	User            string
	CredentialsFile string
	SystemGUID      string
	// CipherSuite is the IPMI cipher suite: 17 (SHA256 and AES) when 0 or 17, or 3 (SHA1 and AES) for a BMC that cannot do 17.
	CipherSuite int
	// Run runs a command with the password file open (runIPMI, the default, gives the content to the program in its environment) and returns its standard output; Pause waits between two reads of
	// the status (a second, by default) and ends with the context. CommandTime and TotalTime are the time of one command and of the whole fence.
	Run         func(ctx context.Context, argv []string, passwd *os.File) (string, error)
	Pause       func(ctx context.Context) error
	CommandTime time.Duration
	TotalTime   time.Duration
}

// fenceAddrCheck says an address may be the peer's BMC or Redfish endpoint: a unicast address that is not an address of this node.
func fenceAddrCheck(a netip.Addr, allowLoopback bool) error {
	if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() && !allowLoopback || a.IsMulticast() || a.IsLinkLocalUnicast() || a.Is4In6() {
		return errors.New("ha: the BMC address of the fence is not usable")
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, x := range addrs {
			if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() == a && !allowLoopback {
				return errors.New("ha: the BMC address of the fence is an address of this node")
			}
		}
	}
	return nil
}

// FenceFor is the fence of a runtime's fence section: the IPMI one, or the Redfish or Proxmox one by its method.
func FenceFor(r *RuntimeFence) func(ctx context.Context) error {
	if r.Method == config.FenceProxmox {
		f := &ProxmoxFencer{Address: r.Address, Port: r.Port, Node: r.Node, VMID: r.VMID, User: r.User, CredentialsFile: r.CredentialsFile, CAFile: r.CAFile, SystemUUID: r.SystemUUID}
		return f.Fence
	}
	if r.Method == config.FenceRedfish {
		f := &RedfishFencer{Address: r.Address, Port: r.Port, User: r.User, CredentialsFile: r.CredentialsFile, CAFile: r.CAFile, SystemID: r.SystemID, SystemUUID: r.SystemUUID}
		return f.Fence
	}
	return ipmiFencerFor(r).Fence
}

// ipmiFencerFor is the IPMI fence of a runtime's fence section.
func ipmiFencerFor(r *RuntimeFence) *Fencer {
	return &Fencer{Address: r.Address, User: r.User, CredentialsFile: r.CredentialsFile, SystemGUID: r.SystemGUID, CipherSuite: r.CipherSuite}
}

func (f *Fencer) check() error {
	if err := fenceAddrCheck(f.Address, false); err != nil {
		return err
	}
	switch {
	case f.CipherSuite != 0 && f.CipherSuite != 3 && f.CipherSuite != 17:
		return errors.New("ha: the cipher suite of the fence is 3 or 17")
	case !fenceUser.MatchString(f.User):
		return errors.New("ha: the BMC user of the fence is not usable")
	case !guidRe.MatchString(f.SystemGUID) || strings.EqualFold(f.SystemGUID, "00000000-0000-0000-0000-000000000000") || strings.EqualFold(f.SystemGUID, "ffffffff-ffff-ffff-ffff-ffffffffffff"):
		return errors.New("ha: the system GUID of the peer is needed to fence it, and is not usable")
	case !filepath.IsAbs(f.CredentialsFile) || filepath.Clean(f.CredentialsFile) != f.CredentialsFile:
		return errors.New("ha: the credentials file of the fence is not an absolute, clean path")
	}
	return nil
}

// openPassword opens the credentials file through its directory: the directory and the file are checked as opened, and the contents must be what ipmitool reads
// as a password (one line of 1 to 20 bytes with no white space: it would cut anything else short without a word).
func openPassword(path string) (*os.File, error) { return openPasswordMax(path, 20) }

// checkedPassword is the password in the content of a credentials file (its first line), when it is what the tool reads: 1 to limit bytes with no white space.
func checkedPassword(b []byte, limit int) (string, error) {
	pw := strings.TrimSuffix(string(b), "\n")
	if len(pw) < 1 || len(pw) > limit || strings.ContainsAny(pw, " \t\r\n\x00") {
		return "", fmt.Errorf("ha: the BMC password in the credentials file must be 1 to %d bytes on one line with no white space", limit)
	}
	return pw, nil
}

// openPasswordMax is openPassword with the longest password the tool reads (ipmitool: 20 bytes; a Redfish service: more).
func openPasswordMax(path string, limit int) (*os.File, error) {
	r, err := openDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	f, err := openNoLink(r, filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("ha: the credentials file of the fence: %w", err)
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !ownedByUs(fi) || fi.Mode().Perm()&0o077 != 0 || fi.Size() == 0 || fi.Size() > 4096 {
		_ = f.Close()
		return nil, errors.New("ha: the credentials file of the fence must be a regular, non-empty file owned by the service and closed to others (mode 0600)")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := checkedPassword(b, limit); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func (f *Fencer) base() []string {
	cs := "17"
	if f.CipherSuite == 3 {
		cs = "3"
	}
	return []string{"ipmitool", "-I", "lanplus", "-C", cs, "-L", "OPERATOR", "-H", f.Address.String(), "-U", f.User, "-E", "-N", "2", "-R", "2"}
}

// runIPMI is runStdout for ipmitool: the password (the first line of the open file) goes to the program as IPMI_PASSWORD, read with -E, and no descriptor is
// passed. It is in the environment of that process only: the same user and root can read it, as they can the file.
func runIPMI(ctx context.Context, argv []string, passwd *os.File) (string, error) {
	var env []string
	if passwd != nil {
		if _, err := passwd.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		b, err := io.ReadAll(io.LimitReader(passwd, 4097))
		if err != nil {
			return "", err
		}
		pw, err := checkedPassword(b, 20) // checked again: the file may have been rewritten since it was opened
		if err != nil {
			return "", err
		}
		env = []string{"IPMI_PASSWORD=" + pw}
	}
	return runProgram(ctx, argv, nil, env)
}

// runStdout runs a program (found in the fixed directories, owned by root) with the file given as descriptor 3 (not for ipmitool: see runIPMI), and returns what it wrote on its standard
// output; its standard error is kept for the error. A program that exits with a failure gives no output.
func runStdout(ctx context.Context, argv []string, passwd *os.File) (string, error) {
	return runProgram(ctx, argv, passwd, nil)
}

func runProgram(ctx context.Context, argv []string, passwd *os.File, env []string) (string, error) {
	path := argv[0]
	if !filepath.IsAbs(path) {
		p, err := lookTool(path)
		if err != nil {
			return "", err
		}
		path = p
	}
	cmd := exec.CommandContext(ctx, path, argv[1:]...) //nolint:gosec // an absolute path of a root-owned program; the arguments are made here
	cmd.Env = append(childEnv(), env...)
	cmd.WaitDelay = time.Second
	if passwd != nil {
		cmd.ExtraFiles = []*os.File{passwd}
	}
	var out, errb limited
	out.max, errb.max = 64*1024, 2048
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %s", filepath.Base(path), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// limited is a buffer that keeps the first max bytes.
type limited struct {
	b   []byte
	max int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.max - len(l.b); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		l.b = append(l.b, p[:room]...)
	}
	return len(p), nil
}
func (l *limited) String() string { return string(l.b) }

// Fence checks the BMC is the peer's, powers the peer off and waits until its status says it is off. A nil result means the peer is confirmed powered off; any
// error means it is not.
func (f *Fencer) Fence(ctx context.Context) error {
	if err := f.check(); err != nil {
		return err
	}
	pw, err := openPassword(f.CredentialsFile)
	if err != nil {
		return err
	}
	defer func() { _ = pw.Close() }()
	run := f.Run
	if run == nil {
		run = runIPMI
	}
	cmdTime, total := f.CommandTime, f.TotalTime
	if cmdTime <= 0 {
		cmdTime = fenceCommandTime
	}
	if total <= 0 {
		total = fenceTotalTime
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	do := func(args ...string) (string, error) {
		c, cc := context.WithTimeout(ctx, cmdTime)
		defer cc()
		if _, err := pw.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		return run(c, append(f.base(), args...), pw)
	}
	// the identity first: nothing is done to a BMC that is not the peer's
	out, err := do("mc", "guid")
	if err != nil {
		return fmt.Errorf("ha: the identity of the BMC could not be read: %w", err)
	}
	if got := guidOf(out); !strings.EqualFold(got, f.SystemGUID) {
		return fmt.Errorf("ha: the BMC at %s is not the peer's (its system GUID is %q): not fenced", f.Address, got)
	}
	pause := f.Pause
	if pause == nil {
		pause = func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(fencePause):
				return nil
			}
		}
	}
	if askOnly(ctx) {
		out, err := do("chassis", "power", "status")
		switch st := strings.TrimSpace(out); {
		case err != nil:
			return fmt.Errorf("ha: the power state of the peer could not be read: %w", err)
		case st == "Chassis Power is off":
			return nil
		case st == "Chassis Power is on":
			return errPeerOn
		default:
			return fmt.Errorf("ha: the power state of the peer is not one that is known: %q", st)
		}
	}
	if err := beforePowerOff(ctx); err != nil {
		return err
	}
	// the power off may fail or time out and the chassis may be off all the same (it was off before, or the answer was lost): the status is what decides
	_, offErr := do("chassis", "power", "off")
	last, on := offErr, false
	for i := 0; i < fenceChecks; i++ {
		out, err := do("chassis", "power", "status")
		switch {
		case err != nil:
			last = err
		case strings.TrimSpace(out) == "Chassis Power is off":
			return nil
		default:
			on = on || strings.TrimSpace(out) == "Chassis Power is on"
			last = fmt.Errorf("ha: the peer is not off: %q", strings.TrimSpace(out))
		}
		if err := pause(ctx); err != nil {
			return peerStillOn(on, errors.Join(fmt.Errorf("ha: the fence was stopped: %w", err), last))
		}
	}
	return peerStillOn(on, fmt.Errorf("ha: the peer could not be confirmed powered off: %w", last))
}

// guidOf is the GUID in the answer of "mc guid" ("System GUID  : ..."); empty when the answer has no such line.
func guidOf(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "System GUID" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type powerOffKey struct{}

// withPowerOffCheck gives a fence the question it asks after it has read the identity of the peer and right before it gives the order to power it off.
func withPowerOffCheck(ctx context.Context, check func(context.Context) error) context.Context {
	return context.WithValue(ctx, powerOffKey{}, check)
}

// beforePowerOff asks it: an error means that the order is not given. Every fencer calls it.
func beforePowerOff(ctx context.Context) error {
	if check, ok := ctx.Value(powerOffKey{}).(func(context.Context) error); ok {
		return check(ctx)
	}
	return nil
}

type askOnlyKey struct{}

// errPeerOn is the answer of a fence whose controller says that the machine is the peer's and is powered on: one that was asked only, or whose order had no effect.
// A person who says that the peer is powered off is not believed against it.
var errPeerOn = errors.New("ha: the controller of the peer says that it is powered on")

// peerStillOn is the error of a fence that did not power the peer off: on says that the last power state it could read was "on". A read that failed later, or
// that gave no known state, does not take that back.
func peerStillOn(on bool, err error) error {
	if on {
		return fmt.Errorf("%w: %w", errPeerOn, err)
	}
	return err
}

// withAskOnly makes a fence read the identity and the power state of the peer and give no order: nil is a peer that is off, errPeerOn one that is on, anything
// else says nothing about it. A fence that does not know the question is stopped before its order by the check that every fence makes.
func withAskOnly(ctx context.Context) context.Context {
	return withPowerOffCheck(context.WithValue(ctx, askOnlyKey{}, true), func(context.Context) error {
		return errors.New("ha: this fence cannot be asked for the power state alone")
	})
}

func askOnly(ctx context.Context) bool { v, _ := ctx.Value(askOnlyKey{}).(bool); return v }

// FenceResult is what the arbiter is told of a fence: done only when the peer is confirmed off.
func FenceResult(err error) FenceState {
	if err == nil {
		return FenceDone
	}
	return FenceFailed
}
