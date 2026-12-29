// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-apply is the root helper of the management service: it takes the requests the unprivileged service writes into its spool
// directory and makes the configurations in them live (render, install, check, restart), writing the answer back. A systemd path unit
// starts it when a request appears. See internal/applyspool for what it trusts and why.
//
// Every request is a line in the journal with the digest of its configuration and the outcome, written by a process the service cannot
// influence (journald stamps the unit): a record of what was applied that the service, which writes the audit log, cannot forge. Applying
// is limited to one request every -min-interval, so that a service that is taken over cannot keep the signalling service restarting.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
	"github.com/tftsr-llc/tftsr-osbc/internal/hostnet"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// spoolFaultDelay is how long the helper waits before it fails on a fault of the spool: the path unit starts it again at once for as long as
// a request is there, and a helper that fails at once would hit the start limit and stop the whole apply path.
var spoolFaultDelay = 30 * time.Second

func main() {
	vendor, err := license.VendorKey() // a build with a bad vendor key stops here
	if err != nil {
		fmt.Fprintln(os.Stderr, "osbc-apply:", err)
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, func(root, licenseFile string, log io.Writer) applyspool.Applier {
		ap := cfgstore.NewSystemApplier(root)
		ap.Network = hostnet.NewManager(root, hostnet.DefaultStateDir)
		ap.Entitlements = entitlements(licenseFile, vendor, license.HostID, time.Now, log, (&license.ClockGuard{Dir: license.DefaultClockDir, Synced: license.DefaultSynced}).Check)
		ap.Runtime = runtimeFor(root, log)
		ap.SNMPPasswords = func(c config.Config) map[string]string { return snmpPasswords(root, c, log) }
		ap.AfterApply = func(c config.Config, rt render.Runtime) {
			srcs := crlSources(c)
			rendered := renderedLists(srcs, rt.CRLKept)
			write := func(dir string, list []crl.Source, how func(string, []crl.Source, []string) error) {
				d := filepath.Join(root, dir)
				if _, err := os.Stat(d); len(list) == 0 && err != nil {
					return // nothing uses revocation lists here and never did
				}
				if err := how(d, list, rendered); err != nil {
					_, _ = fmt.Fprintln(log, "osbc-apply: the revocation list sources were not written:", err)
				}
			}
			write(crl.FinalDir, srcs, crl.WritePrivateSources) // root's copy is the installer's, with the authorities where they are
			// The fetcher is not in the group that reads /etc/osbc/tls: it is given a copy of the authorities (public certificates) and of the sources, in a
			// directory that root owns and it can only read (root never writes into the directory the fetcher owns).
			staged := make([]crl.Source, 0, len(srcs))
			for _, s := range srcs {
				name := filepath.Join(crl.SourcesDir, s.Context+".ca.pem")
				if b, err := os.ReadFile(filepath.Join(root, s.CAFile)); err == nil && len(b) <= 1<<20 { //nolint:gosec // a CA file the configuration names, under /etc/osbc/tls
					cert, cerr := crl.CertificatesOnly(b)
					if cerr != nil {
						_, _ = fmt.Fprintln(log, "osbc-apply: the authorities of", s.Context, "are not certificates")
					} else if err := crl.WriteFile(filepath.Join(root, crl.SourcesDir), s.Context+".ca.pem", cert); err != nil {
						_, _ = fmt.Fprintln(log, "osbc-apply: the authorities were not copied for the fetcher:", err)
					}
				}
				staged = append(staged, crl.Source{Context: s.Context, URLs: s.URLs, CAFile: name, Live: s.Live})
			}
			write(crl.SourcesDir, staged, crl.WriteSources)
			writeOCSPSources(root, c, log)
		}
		return ap
	}))
}

// runtimeFor is what the applier knows of the host when it renders: which revocation lists are on disk, the password of the session database of a pair, the
// passwords of the capture receivers and the key of the topology masking.
func runtimeFor(root string, log io.Writer) func(config.Config) render.Runtime {
	return func(c config.Config) render.Runtime {
		srcs := crlSources(c)
		for i := range srcs {
			srcs[i].CAFile = filepath.Join(root, srcs[i].CAFile)
		}
		rt := render.Runtime{CRLKept: crl.Kept(filepath.Join(root, render.CRLDir), srcs, time.Now())}
		if c.HA != nil {
			rt.SessionPassword = sessionPassword(log)
		}
		rt.CaptureKeys = captureKeys(root, c, log)
		rt.SNMPPasswords = snmpPasswords(root, c, log)
		return rt
	}
}

// ConfirmNetwork passes the confirmation of the host's network on to the applier: it is not an apply and is not limited like one.
func (l *limiter) ConfirmNetwork(tag string) error {
	if nc, ok := l.inner.(applyspool.NetworkConfirmer); ok {
		return nc.ConfirmNetwork(tag)
	}
	return errors.New("this host does not manage its network")
}

// Handle finds what an applier can do by these: the limiter passes on each, or a request is served as less than was asked. (Maintenance has a helper of its own.)
var (
	_ applyspool.CuttingApplier   = (*limiter)(nil)
	_ applyspool.LeftOverApplier  = (*limiter)(nil)
	_ applyspool.Reapplier        = (*limiter)(nil)
	_ applyspool.SNMPApplier      = (*limiter)(nil)
	_ applyspool.NetworkConfirmer = (*limiter)(nil)
	_ interface {
		TakeRestartReport() *keepcalls.Report
		TakeJournalRestartFailed() bool
	} = (*limiter)(nil)
)

// limiter refuses an apply that comes sooner than min after the one before (also a failed one: it restarted the service too). The time is
// kept in a file of the helper's own directory, because the helper is started anew for every request.
type limiter struct {
	inner applyspool.Applier
	file  string
	min   time.Duration
	now   func() time.Time
}

func (l *limiter) Apply(c config.Config) error { return l.limited(l.file, c, l.inner.Apply) }

// ApplyCutting has the same limit. With an applier that cannot do it, it is an ordinary apply, which refuses as before.
func (l *limiter) ApplyCutting(c config.Config) error {
	if a, ok := l.inner.(applyspool.CuttingApplier); ok {
		return l.limited(l.file, c, a.ApplyCutting)
	}
	return l.Apply(c)
}

// ApplyLeftOver has the same limit. With an applier that cannot do it, it is the apply that was asked for otherwise.
func (l *limiter) ApplyLeftOver(c config.Config, cut bool) error {
	if a, ok := l.inner.(applyspool.LeftOverApplier); ok {
		return l.limited(l.file, c, func(c config.Config) error { return a.ApplyLeftOver(c, cut) })
	}
	if cut {
		return l.ApplyCutting(c)
	}
	return l.Apply(c)
}

// Reapply has a limit of its own: a load must not keep a person's commit waiting, nor a commit the load that drops an ended list.
func (l *limiter) Reapply(c config.Config) error {
	r, ok := l.inner.(applyspool.Reapplier)
	if !ok {
		return errors.New("this helper cannot load the TLS profile without a restart")
	}
	return l.limited(l.file+"-load", c, r.Reapply)
}

func (l *limiter) limited(file string, c config.Config, apply func(config.Config) error) error {
	if l.min > 0 {
		if b, err := os.ReadFile(file); err == nil { //nolint:gosec // the helper's own state directory
			if last, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b))); err == nil {
				if wait := l.min - l.now().Sub(last); wait > 0 {
					return fmt.Errorf("configurations are applied at most one every %s (the last was %s ago): try again in %s",
						l.min, l.now().Sub(last).Round(time.Second), wait.Round(time.Second))
				}
			}
		}
	}
	err := apply(c)
	var ringing *keepcalls.RingingError
	if l.min > 0 && !errors.As(err, &ringing) { // a refusal for a ringing call restarted nothing
		_ = os.WriteFile(file, []byte(l.now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600)
	}
	return err
}

// ApplySNMP is not limited: it restarts the agent and no service of the calls.
func (l *limiter) ApplySNMP(c config.Config) error {
	if a, ok := l.inner.(applyspool.SNMPApplier); ok {
		return a.ApplySNMP(c)
	}
	return errors.New("this host cannot set up the SNMPv3 agent alone")
}

// TakeRestartReport passes on what the applier says of the calls.
func (l *limiter) TakeRestartReport() *keepcalls.Report {
	if r, ok := l.inner.(interface {
		TakeRestartReport() *keepcalls.Report
	}); ok {
		return r.TakeRestartReport()
	}
	return nil
}

// TakeJournalRestartFailed passes on what the applier says of journald.
func (l *limiter) TakeJournalRestartFailed() bool {
	j, ok := l.inner.(interface{ TakeJournalRestartFailed() bool })
	return ok && j.TakeJournalRestartFailed()
}

// run returns the exit status: 0 done (also when there was nothing to do, when a configuration was refused or a request was not honest:
// those are answers to the service and lines in the journal, not failures of the helper), 1 the spool could not be used, 2 bad usage.
func run(args []string, stdout, stderr io.Writer, newApplier func(root, licenseFile string, log io.Writer) applyspool.Applier) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	usage := func() int {
		out(stderr, "usage: osbc-apply run -spool DIR -owner USER [-root DIR] [-state-dir DIR] [-min-interval DURATION] [-license-file FILE]")
		return 2
	}
	if len(args) > 0 && args[0] == "hostnet-revert" {
		return hostnetRevert(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "install-files" {
		return installFiles(args[1:], stderr, newApplier)
	}
	if len(args) == 0 || args[0] != "run" {
		return usage()
	}
	fs := flag.NewFlagSet("osbc-apply run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	spool := fs.String("spool", "", "the spool directory of the service")
	owner := fs.String("owner", "", "the user the service runs as")
	root := fs.String("root", "/", "the directory the configuration is installed under (/ on the SBC)")
	licenseFile := fs.String("license-file", license.DefaultFile, "the host's license file")
	stateDir := fs.String("state-dir", "/var/lib/osbc-apply", "the helper's own directory (the time of the last apply)")
	minInterval := fs.Duration("min-interval", 10*time.Second, "the least time between two applies (0 switches the limit off)")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *spool == "" || *owner == "" || *minInterval < 0 {
		return usage()
	}
	u, err := user.Lookup(*owner)
	if err != nil {
		out(stderr, "osbc-apply: no such user:", *owner)
		return 2
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		out(stderr, "osbc-apply: the user id of", *owner, "is not a number")
		return 2
	}
	ap := &limiter{inner: newApplier(*root, *licenseFile, stderr), file: filepath.Join(*stateDir, "last-apply"), min: *minInterval, now: time.Now}
	handled := 0
	for {
		res, err := applyspool.Handle(*spool, ap, uid)
		switch {
		case errors.Is(err, applyspool.ErrNoRequest):
			if handled == 0 {
				out(stdout, "osbc-apply: nothing to do")
			}
			return 0
		case errors.Is(err, applyspool.ErrSpool):
			out(stderr, "osbc-apply:", err)
			time.Sleep(spoolFaultDelay)
			return 1
		case err != nil && res.ID == "":
			out(stderr, "osbc-apply: refused request:", err)
			handled++
			continue
		case err != nil:
			out(stderr, "osbc-apply: request", res.ID, "could not be answered:", err)
			return 1
		}
		handled++
		if res.OK {
			out(stdout, "osbc-apply: request", res.ID, "config", res.Digest, "applied")
		} else {
			out(stdout, "osbc-apply: request", res.ID, "config", res.Digest, "refused:", res.Error)
		}
	}
}

// stdin is where install-files reads the configuration (a variable for the tests).
var stdin io.Reader = os.Stdin

// installFiles writes the files of the configuration on the standard input, as an apply would, and restarts no service of the calls: osbc-upgrade runs it after it
// changed the packages. 0 done, 1 refused or failed, 2 bad usage.
func installFiles(args []string, stderr io.Writer, newApplier func(root, licenseFile string, log io.Writer) applyspool.Applier) int {
	fs := flag.NewFlagSet("osbc-apply install-files", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "/", "the directory the configuration is installed under (/ on the SBC)")
	licenseFile := fs.String("license-file", license.DefaultFile, "the host's license file")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-apply install-files [-root DIR] [-license-file FILE] < CONFIGURATION")
		return 2
	}
	c, err := config.Parse(stdin)
	if err == nil {
		ap, ok := newApplier(*root, *licenseFile, stderr).(interface{ InstallFiles(config.Config) error })
		if !ok {
			err = errors.New("this applier cannot write the files alone")
		} else {
			err = ap.InstallFiles(c)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-apply:", err)
		return 1
	}
	return 0
}

// hostnetRevert undoes a change of the host's network that nobody confirmed. The timer that applying armed runs it, and so does the unit that runs
// before NetworkManager at boot: a pending marker is a revert, whatever the clock says. With nothing pending it does nothing.
func hostnetRevert(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("osbc-apply hostnet-revert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "/", "the directory the keyfiles are under (/ on the SBC)")
	state := fs.String("state-dir", hostnet.DefaultStateDir, "the directory of the record and the pending marker")
	tag := fs.String("tag", "", "revert only the change with this tag (the timer was armed for it)")
	boot := fs.Bool("boot", false, "put the files back and run no command (the unit that runs before NetworkManager)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-apply hostnet-revert [-root DIR] [-state-dir DIR] [-tag TAG] [-boot]")
		return 2
	}
	m := hostnet.NewManager(*root, *state)
	m.FilesOnly = *boot
	pend, pending, err := m.Pending()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-apply:", err)
		return 1
	}
	if !pending || (*tag != "" && pend.Tag != *tag) { // a timer armed for a change that was confirmed or replaced reverts nothing
		_, _ = fmt.Fprintln(stdout, "osbc-apply: nothing pending")
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := m.RevertIf(ctx, pend.Tag); err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-apply:", err)
		if !*boot { // the timer is a one-shot: a revert that did not complete is tried again soon (the boot unit is tried again by the next boot)
			_ = m.ArmRetry(ctx, time.Minute, pend.Tag)
		}
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "osbc-apply: the change of the network that was not confirmed is reverted")
	return 0
}

// entitlements gives the applier what the host's license allows, read afresh at every apply, so that a license installed (or one that
// expired) takes effect at the next commit. A license that is refused, or a machine that has no id to bind it to, is the free tier, and the
// journal says why: the SBC must go on rendering, and the reason is for the operator, not for SIP peers.
func entitlements(file string, pub ed25519.PublicKey, hostID func() (string, error), now func() time.Time, log io.Writer, clock func(time.Time) license.ClockReport) func() license.Entitlements {
	return func() license.Entitlements {
		id, err := hostID()
		if err != nil {
			_, _ = fmt.Fprintln(log, "osbc-apply: no host id, rendering for the free tier:", err)
			return license.Free()
		}
		st, err := license.LoadFile(file, pub, id, now())
		if err != nil {
			_, _ = fmt.Fprintln(log, "osbc-apply: the license was refused, rendering for the free tier:", err)
			return license.Free()
		}
		if st.State == license.StateGrace || st.State == license.StateExpired {
			_, _ = fmt.Fprintln(log, "osbc-apply: NOTICE: the license has expired ("+string(st.State)+"); the system is not operating under a valid license")
		}
		if n := license.V2Notice(st.State, st.UpdatesUntil, st.GraceEnds); n != "" {
			_, _ = fmt.Fprintln(log, "osbc-apply: NOTICE ("+string(st.State)+"):", n)
		}
		if clock != nil {
			rep := license.ClockFor(st, clock(now())) // before the lock: it is the license as it was made that says whether it depends on the clock
			if n := license.ClockNotice(license.PublishedClockOf(rep)); n != "" {
				_, _ = fmt.Fprintln(log, "osbc-apply: NOTICE (clock):", n)
			}
			if license.WithClock(st, rep).State == license.StateClockLocked {
				_, _ = fmt.Fprintln(log, "osbc-apply: the clock was behind the highest time this host has seen for longer than the grace period, rendering for the free tier")
				return license.Free()
			}
		}
		return st.Entitlements
	}
}

// The password of the session database of a pair is derived from the pair's key, which only the user osbc-ha reads: osbc-ha-password.service, run as that user,
// leaves the derived password (not the key) in a file of that user's group, which this helper is a member of. This helper has no capability, so it cannot become
// that user, nor read its files by being root.
const (
	haPasswordUnit = "osbc-ha-password.service"
	haPasswordFile = "/run/osbc-ha-password/password" //nolint:gosec // the path of a file, not a credential
	maxPassword    = 256
)

// askPassword starts the unit and returns what it left. A variable so that the tests can answer instead.
var askPassword = func() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "start", haPasswordUnit).CombinedOutput(); err != nil { //nolint:gosec // a fixed program and unit
		return nil, fmt.Errorf("%s did not run: %w: %s", haPasswordUnit, err, strings.TrimSpace(string(out[:min(len(out), 200)])))
	}
	return readPasswordFile(haPasswordFile)
}

// readPasswordFile reads the file the unit made: a regular file (never a link), of a sane size.
func readPasswordFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the fixed path of the unit's file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxPassword {
		return nil, errors.New("the password file is not a regular file of a sane size")
	}
	return io.ReadAll(io.LimitReader(f, maxPassword))
}

// sessionPassword is the password of the session database of a pair; empty, with the reason on the log, when it cannot be had: the configuration is then not
// rendered (render.ErrSessionPassword) rather than made with a database anyone on the link can write.
func sessionPassword(log io.Writer) string {
	out, err := askPassword()
	pw := strings.TrimSuffix(string(out), "\n")
	if err == nil && len(pw) != 64 {
		err = errors.New("the answer is not a password")
	}
	if err != nil {
		_, _ = fmt.Fprintln(log, "osbc-apply: no password for the session database of the pair:", err)
		return ""
	}
	return pw
}

// crlSources are the contexts with addresses for revocation lists. Those of MSRPS are read by the relay as they are kept, not through a profile.
func crlSources(c config.Config) []crl.Source {
	live := map[string]bool{}
	if c.MSRP != nil {
		live[c.MSRP.TLSContext] = true
	}
	for _, t := range c.Trunks {
		live[t.MSRPTLSContext] = true
	}
	var srcs []crl.Source
	for _, tc := range c.TLSContexts {
		if len(tc.CRLURLs) > 0 {
			srcs = append(srcs, crl.Source{Context: tc.Name, URLs: tc.CRLURLs, CAFile: tc.CAFile, Live: live[tc.Name]})
		}
	}
	return srcs
}

// renderedLists names the contexts whose list the rendered profile has.
func renderedLists(srcs []crl.Source, kept map[string]bool) []string {
	var out []string
	for _, s := range srcs {
		if !s.Live && kept[s.Context] {
			out = append(out, s.Context)
		}
	}
	return out
}
