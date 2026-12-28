// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-license tells an operator what to give the license server (the host id of this machine) and what the license file on this
// machine says. It verifies against the vendor key compiled into the binary.
package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// newGuard makes the clock guard that keeps its state in dir (a test replaces it).
var newGuard = func(dir string) *license.ClockGuard {
	return &license.ClockGuard{Dir: dir, Synced: license.DefaultSynced}
}

// ackOwnerIDs gives the user ids whose requests to acknowledge the clock are taken besides root's: the management service's user (a test replaces it).
var ackOwnerIDs = func(name string) []int {
	u, err := user.Lookup(name)
	if err != nil {
		return nil
	}
	n, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil
	}
	return []int{n}
}

// tellSignalling puts the number of calls the license allows (0: no bound), and whether a 911 call may go over it, into the running signalling
// service, where they take over from the ones of the configuration.
var tellSignalling = func(calls int, over bool, timeout time.Duration) error {
	socket, o := strings.TrimPrefix(controlSocket, "unix:"), 0
	if over {
		o = 1
	}
	if _, err := binrpc.Call(socket, timeout, "htable.seti", "lic", "over", o); err != nil {
		return err
	}
	_, err := binrpc.Call(socket, timeout, "htable.seti", "lic", "cap", calls)
	return err
}

var (
	controlSocket = sigstatus.ControlSocket
	// push is waited for by the start of the signalling service, which the service manager gives 90 s: it takes at most pushWait in all, a try at
	// most pushTry (the socket is there before the service answers on it), with pushPause between two
	pushWait  = 10 * time.Second
	pushTry   = time.Second
	pushPause = 500 * time.Millisecond
)

// push says the published number of calls to the signalling service. With nothing published there is nothing to say: the publisher says it
// itself once it has run.
func push(outFile string, now func() time.Time) error {
	end := time.Now().Add(pushWait)
	for {
		p, err := license.ReadPublished(outFile, now())
		if err != nil {
			return err
		}
		e := license.Entitlements{Edition: p.Edition, Unlimited: p.Unlimited, MaxSessions: p.MaxSessions}
		err = tellSignalling(e.SessionCap(), e.EmergencyOverCap(), min(pushTry, time.Until(end)))
		if err == nil || time.Until(end) <= pushPause {
			return err
		}
		time.Sleep(pushPause)
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, license.HostID, license.VendorKey, time.Now, os.Geteuid()))
}

// run returns 0 done (a host with no license is the free tier, not a failure), 1 the license was refused or the host id cannot be made,
// 2 bad usage.
func run(args []string, stdout, stderr io.Writer, hostID func() (string, error), pub func() (ed25519.PublicKey, error), now func() time.Time, euid int) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	usage := func() int {
		out(stderr, "usage: osbc-license host-id")
		out(stderr, "       osbc-license show [-file FILE] [-chrony-conf FILE]")
		out(stderr, "       osbc-license publish [-file FILE] [-out FILE] [-clock-dir DIR] [-ack-dir DIR] [-ack-owner USER] [-chrony-conf FILE]   (root: writes the state the services show)")
		out(stderr, "       osbc-license push [-out FILE]   (says the published number of calls to the signalling service)")
		return 2
	}
	if len(args) == 0 || (args[0] != "host-id" && args[0] != "show" && args[0] != "publish" && args[0] != "push") {
		return usage()
	}
	fs := flag.NewFlagSet("osbc-license "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", license.DefaultFile, "the license file")
	outFile := fs.String("out", license.DefaultStatusFile, "publish: where the state is written, and where show (as an ordinary user) reads it")
	clockDir := fs.String("clock-dir", license.DefaultClockDir, "where the clock-rollback guard keeps its state (root only)")
	ackDir := fs.String("ack-dir", license.DefaultAckDir, "publish: where a request to acknowledge a clock rollback is left by the management service")
	chronyConf := fs.String("chrony-conf", "/etc/chrony.conf", "the chrony configuration whose time sources are checked (a subscription license requires two)")
	ackOwner := fs.String("ack-owner", "osbc", "publish: the user whose request to acknowledge a clock rollback is taken (root's always is)")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return usage()
	}
	if args[0] == "show" && euid != 0 {
		// an ordinary user cannot work out the host id, so shows what the root publisher wrote
		p, err := license.ReadPublished(*outFile, now())
		if err != nil {
			out(stderr, "osbc-license: no current license state is published (run as root, or start osbc-license-publish.service):", err)
			return 1
		}
		printState(stdout, p, nil)
		printBuild(stdout, buildinfo.Version, buildinfo.ReleaseDate)
		return 0
	}
	if args[0] == "push" {
		if err := push(*outFile, now); err != nil {
			out(stderr, "osbc-license: the signalling service was not told the number of calls (it has the one of its configuration until the next publishing):", err)
			return 1
		}
		return 0
	}
	if (args[0] == "host-id" || args[0] == "publish") && euid != 0 {
		out(stderr, "osbc-license: run as root: the hardware id of the machine is readable by root only, and the id must be the one the services use")
		return 1
	}
	id, err := hostID()
	if err != nil {
		out(stderr, "osbc-license:", err)
		return 1
	}
	if args[0] == "host-id" {
		out(stdout, id)
		return 0
	}
	vendor, kerr := pub()
	if kerr != nil {
		out(stderr, "osbc-license:", kerr)
		return 1
	}
	st, err := license.LoadFile(*file, vendor, id, now())
	guard := newGuard(*clockDir)
	if args[0] == "publish" {
		// the clock is looked at first: a request to acknowledge a rollback is taken once the rollback is known
		stOrig := st
		rep, cerr := watchClock(guard, st, now(), *ackDir, *ackOwner, stderr)
		st = license.WithClock(st, rep)
		// a refused license is published as the free tier it is, and the failure is reported
		ts := license.CheckTimeSources(*chronyConf)
		if n := license.TimeSourcesNotice(license.PublishedTimeSourcesOf(stOrig, ts)); n != "" { // the license as it was made decides, not the one a lock made
			out(stderr, "osbc-license: time configuration:", n)
		}
		perr := license.PublishFull(*outFile, stOrig, now(), rep, ts)
		// after the state is written (a push at the start of the signalling service reads it), and also when it could not be
		if terr := tellSignalling(st.Entitlements.SessionCap(), st.Entitlements.EmergencyOverCap(), 5*time.Second); terr != nil {
			out(stderr, "osbc-license: the signalling service was not told the number of calls (it keeps the one it has):", terr)
		}
		if perr != nil {
			out(stderr, "osbc-license:", perr)
			return 1
		}
		if err != nil {
			out(stderr, "osbc-license: the license was refused, published as free:", err)
			return 1
		}
		if cerr != nil {
			return 1
		}
		out(stdout, "published", st.State)
		return 0
	}
	stOrig := st
	rep := license.ClockFor(st, guard.Check(now())) // show only looks: the keeper of the state is the publisher
	st = license.WithClock(st, rep)
	if err != nil {
		out(stdout, "state: free (the license file was refused)")
		out(stderr, "osbc-license:", err)
		return 1
	}
	e := st.Entitlements
	fl := make([]string, len(e.Features))
	for i, f := range e.Features {
		fl[i] = string(f)
	}
	published := license.PublishedWithClock(st, now(), rep)
	published.TimeSources = license.PublishedTimeSourcesOf(stOrig, license.CheckTimeSources(*chronyConf))
	printState(stdout, published, fl)
	printBuild(stdout, buildinfo.Version, buildinfo.ReleaseDate)
	return 0
}

// printState writes the state in the form operators and scripts read; features are known only to a root that read the file itself.
func printState(w io.Writer, p license.Published, features []string) {
	out := func(a ...any) { _, _ = fmt.Fprintln(w, a...) }
	out("state:", p.State)
	out("edition:", p.Edition)
	if p.Unlimited {
		out("sessions: unlimited")
	} else {
		out("sessions:", p.MaxSessions)
	}
	if features != nil {
		out("features:", strings.Join(features, ","))
	}
	if !p.Expires.IsZero() {
		out("expires:", p.Expires.UTC().Format(time.RFC3339))
	}
	if !p.GraceEnds.IsZero() {
		out("grace ends:", p.GraceEnds.UTC().Format(time.RFC3339))
	}
	if !p.UpdatesUntil.IsZero() {
		out("updates until:", p.UpdatesUntil.UTC().Format(time.RFC3339))
	}
	if p.State == license.StateGrace || p.State == license.StateExpired {
		out("NOTICE: this license has expired; the system is not operating under a valid license")
	}
	if n := license.V2Notice(p.State, p.UpdatesUntil, p.GraceEnds); n != "" {
		out("NOTICE:", n)
	}
	if t := p.TimeSources; t != nil {
		if len(t.Offending) > 0 {
			out("time sources:", t.State, "("+strings.Join(t.Offending, ", ")+")")
		} else {
			out("time sources:", t.State)
		}
		if n := license.TimeSourcesNotice(t); n != "" {
			out("NOTICE:", n)
		}
	}
	if p.Clock != nil {
		out("clock:", p.Clock.Mode)
		if !p.Clock.AckedAt.IsZero() {
			out("clock acknowledged:", p.Clock.AckedAt.UTC().Format(time.RFC3339), "by", p.Clock.AckedBy)
		}
		if n := license.ClockNotice(p.Clock); n != "" {
			out("NOTICE:", n)
		}
	}
}

// watchClock looks at the clock for the publisher and takes a request to acknowledge a rollback. It never stops the publishing: a guard that cannot
// work (a missing or unsafe directory) is reported and the license is published as it is, since a fault of the guard must not take a licensed
// system down. The error says the guard failed.
func watchClock(g *license.ClockGuard, st license.Status, now time.Time, ackDir, ackOwner string, stderr io.Writer) (license.ClockReport, error) {
	out := func(a ...any) { _, _ = fmt.Fprintln(stderr, a...) }
	rep, err := g.Observe(now)
	if err != nil {
		out("osbc-license: the clock guard cannot work, the license is published without it:", err)
		// a request that stays would start this run again at once, for as long as the guard cannot work: it is dropped (the administrator asks again)
		if by, ok, _ := license.TakeAckRequest(ackDir, now, ackOwnerIDs(ackOwner)...); ok {
			out("osbc-license: the request of", by, "to acknowledge the clock was dropped: the guard cannot work")
		}
		return license.ClockReport{Mode: license.ClockOK}, err
	}
	by, ok, terr := license.TakeAckRequest(ackDir, now, ackOwnerIDs(ackOwner)...)
	switch {
	case terr != nil:
		out("osbc-license: a request to acknowledge the clock was refused:", terr)
	case ok:
		ack, aerr := g.Ack(now, by)
		switch {
		case errors.Is(aerr, license.ErrNoRollback):
			out("osbc-license: the clock was to be acknowledged by", by+", but there is nothing to acknowledge: the clock is fine")
		case aerr != nil:
			out("osbc-license: the clock acknowledgement failed:", aerr)
		default:
			out("osbc-license: the clock was acknowledged by", by)
			rep = ack
		}
	}
	switch {
	case rep.Corrected && rep.Moved > 0:
		out("osbc-license: clock: the clock is synchronised and was", license.DaysPhrase(rep.Moved), "behind the highest time seen: the mark was moved back to the clock")
	case rep.Corrected:
		out("osbc-license: clock: the clock caught up with the highest time seen: the rollback is over (the grace it used stays counted until the clock is synchronised or an administrator acknowledges)")
	}
	rep = license.ClockFor(st, rep) // whether the license depends on the clock decides what the notice may say
	if n := license.ClockNotice(license.PublishedClockOf(rep)); n != "" {
		out("osbc-license: clock:", n)
	}
	return rep, nil
}

// printBuild says which build this is: a perpetual license is judged against the build's version and release date. A build from the source
// tree has neither, so its period is not checked, which an operator must be able to see; a build with only one of them, or with a value that
// is not valid, is refused by that judgement, which must be visible too.
func printBuild(w io.Writer, version, released string) {
	b, err := license.BuildFrom(version, released)
	switch {
	case err != nil:
		_, _ = fmt.Fprintf(w, "build: invalid version or release date (%s): a perpetual license is refused\n", err)
	case b == (license.Build{}):
		_, _ = fmt.Fprintln(w, "build: development build (not released: the period of a perpetual license is not checked)")
	default:
		_, _ = fmt.Fprintf(w, "build: %s, released %s\n", version, released)
	}
}
