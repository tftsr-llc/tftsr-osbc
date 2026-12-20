// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-crl keeps the certificate revocation lists of the peers' authorities. It is two programs in one file so that the one that talks to the network is
// not the one that decides what the signalling service trusts:
//
//	osbc-crl fetch    runs as the user osbc-crl: fetches the lists from the addresses the configuration names into a staging directory it owns, and publishes when
//	                  it tried and what went wrong (never a path).
//	osbc-crl install  runs as root, with no network: checks what was staged again against the authorities of each context, installs it where the signalling
//	                  service reads, publishes what is installed, and asks the signalling service to load the lists when one changed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
)

const (
	fetchStatus   = "/run/osbc-crl/fetch.json"
	installStatus = "/run/osbc-crl-installed/status.json"
	kamcmd        = "/usr/sbin/kamcmd"
	kamailioCtl   = "unix:/run/kamailio/kamailio_ctl"
	reloadLimit   = 15 * time.Second
	fetchLimit    = 240 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, reloadSignalling, os.Geteuid()))
}

func usage(w io.Writer) int {
	_, _ = fmt.Fprintln(w, "usage: osbc-crl fetch [-staging DIR] [-status FILE] | osbc-crl install [-staging DIR] [-final DIR] [-status FILE]")
	return 2
}

func uidOf(name string) (int, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	uid, err := strconv.Atoi(u.Uid)
	return uid, err == nil
}

// reloadResult says whether the service read the profile: kamcmd exits 0 when the answer is a fault ("error: 500 - ..."), so the reply is what is read.
func reloadResult(out []byte, err error) error {
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(out, []byte("Ok.")) {
		return errors.New("the signalling service did not say it read the profile")
	}
	return nil
}

func reloadSignalling() error {
	ctx, cancel := context.WithTimeout(context.Background(), reloadLimit)
	defer cancel()
	out, err := exec.CommandContext(ctx, kamcmd, "-s", kamailioCtl, "tls.reload").Output() //nolint:gosec // a fixed program with fixed arguments
	return reloadResult(out, err)
}

func run(args []string, stdout, stderr io.Writer, reload func() error, euid int) int {
	if len(args) == 0 {
		return usage(stderr)
	}
	if args[0] == "reload" { // the unit of the signalling service runs this for a reload: it fails when the service did not read the profile
		if err := reload(); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-crl: the TLS profile was not read:", err)
			return 1
		}
		return 0
	}
	fs := flag.NewFlagSet("osbc-crl "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	staging := fs.String("staging", crl.StagingDir, "the fetcher's directory")
	sources := fs.String("sources", crl.SourcesDir, "where the fetcher reads where to fetch from (fetch)")
	final := fs.String("final", crl.FinalDir, "the directory the signalling service reads")
	status := fs.String("status", "", "where the state is published")
	fetcher := fs.String("fetcher", "osbc-crl", "the user the fetcher runs as (install)")
	ocspSources := fs.String("ocsp-sources", ocsp.SourcesDir, "where the OCSP sources are")
	ocspStaging := fs.String("ocsp-staging", ocsp.StagingDir, "the fetcher's directory for OCSP answers")
	ocspStatus := fs.String("ocsp-status", ocsp.InstallStatus, "where the OCSP state is published (install)")
	switch args[0] {
	case "fetch", "install":
	default:
		return usage(stderr)
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	now := time.Now()
	if args[0] == "fetch" {
		if euid == 0 {
			_, _ = fmt.Fprintln(stderr, "osbc-crl: fetch does not run as root: it talks to the network")
			return 1
		}
		out := *status
		if out == "" {
			out = fetchStatus
		}
		// the lists and the OCSP answers do not wait for each other: one failing leaves the other done
		code := func() int {
			srcs, _, err := crl.ReadSources(filepath.Join(*sources, crl.SourcesFile))
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "osbc-crl:", err)
				return 1
			}
			var prev crl.FetchStatus
			if b, err := os.ReadFile(out); err == nil { //nolint:gosec // our own status file
				_ = json.Unmarshal(b, &prev)
			}
			ctx, cancel := context.WithTimeout(context.Background(), fetchLimit) // under the unit's own limit: a status is published even when the time ran out
			defer cancel()
			st := crl.Fetch(ctx, *staging, srcs, prev, now)
			if err := crl.PublishJSON(out, st); err != nil {
				_, _ = fmt.Fprintln(stderr, "osbc-crl: the state could not be published")
				return 1
			}
			_, _ = fmt.Fprintf(stdout, "fetched %d contexts\n", len(srcs))
			return 0
		}()
		octx, ocancel := context.WithTimeout(context.Background(), fetchLimit)
		defer ocancel()
		if err := ocspFetch(octx, *ocspSources, *ocspStaging, now); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-crl: OCSP:", err)
			code = 1
		}
		return code
	}
	if euid != 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-crl: install runs as root")
		return 1
	}
	// the lists and the OCSP answers do not wait for each other: one failing leaves the other done
	code := func() int {
		fetcherUID := -1 // the staging directory is the fetcher's: only that user's directory is read besides root's own
		if *fetcher != "" {
			uid, ok := uidOf(*fetcher)
			if !ok {
				_, _ = fmt.Fprintln(stderr, "osbc-crl: the fetcher's user does not exist: nothing can be installed")
				return 1
			}
			fetcherUID = uid
		}
		out := *status
		if out == "" {
			out = installStatus
		}
		srcs, rendered, err := crl.ReadSources(filepath.Join(*final, crl.SourcesFile))
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-crl:", err)
			return 1
		}
		changed := false
		for _, s := range srcs {
			c, err := crl.Install(*staging, *final, s, now, fetcherUID)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "osbc-crl: %s: %v\n", s.Context, err)
			}
			changed = changed || c && !s.Live
		}
		if err := crl.PublishJSON(out, crl.Installed(*final, srcs, rendered, now)); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-crl: the state could not be published")
			return 1
		}
		// A load that failed is asked for again at the next run (the file is installed, so nothing changes then): the marker stays until one works.
		pending := filepath.Join(filepath.Dir(out), "reload-pending")
		if _, err := os.Lstat(pending); err == nil { //nolint:gosec // beside the status file the unit names
			changed = true
		}
		if changed {
			if err := os.WriteFile(pending, nil, 0o600); err != nil { //nolint:gosec // beside the status file the unit names
				_, _ = fmt.Fprintln(stderr, "osbc-crl: the marker of a load could not be written")
			}
			if err := reload(); err != nil {
				_, _ = fmt.Fprintln(stderr, "osbc-crl: the signalling service did not load the lists:", err)
				return 1
			}
			_ = os.Remove(pending) //nolint:gosec // beside the status file the unit names
		}
		_, _ = fmt.Fprintf(stdout, "installed %d contexts, changed=%t\n", len(srcs), changed)
		return 0
	}()
	if err := ocspInstall(*ocspSources, *ocspStaging, *ocspStatus, now); err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-crl: OCSP:", err)
		code = 1
	}
	return code
}
