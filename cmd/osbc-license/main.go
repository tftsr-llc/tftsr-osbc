// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-license tells an operator what to give the license server (the host id of this machine) and what the license file on this
// machine says. It verifies against the vendor key compiled into the binary.
package main

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, license.HostID, license.VendorKey, time.Now, os.Geteuid()))
}

// run returns 0 done (a host with no license is the free tier, not a failure), 1 the license was refused or the host id cannot be made,
// 2 bad usage.
func run(args []string, stdout, stderr io.Writer, hostID func() (string, error), pub func() ed25519.PublicKey, now func() time.Time, euid int) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	usage := func() int {
		out(stderr, "usage: osbc-license host-id")
		out(stderr, "       osbc-license show [-file FILE]")
		out(stderr, "       osbc-license publish [-file FILE] [-out FILE]   (root: writes the state the services show)")
		return 2
	}
	if len(args) == 0 || (args[0] != "host-id" && args[0] != "show" && args[0] != "publish") {
		return usage()
	}
	fs := flag.NewFlagSet("osbc-license "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", license.DefaultFile, "the license file")
	outFile := fs.String("out", license.DefaultStatusFile, "publish: where the state is written, and where show (as an ordinary user) reads it")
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
	st, err := license.LoadFile(*file, pub(), id, now())
	if args[0] == "publish" {
		// a refused license is published as the free tier it is, and the failure is reported
		if perr := license.Publish(*outFile, st, now()); perr != nil {
			out(stderr, "osbc-license:", perr)
			return 1
		}
		if err != nil {
			out(stderr, "osbc-license: the license was refused, published as free:", err)
			return 1
		}
		out(stdout, "published", st.State)
		return 0
	}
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
	printState(stdout, license.PublishedOf(st, now()), fl)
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
