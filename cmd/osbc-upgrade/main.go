// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-upgrade checks an upgrade medium (docs/UPGRADE.md). This slice only verifies: it reads a mounted ISO, checks its signature against the keys of the
// host and its packages against the manifest, and says whether it may upgrade this host. It changes nothing.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// DefaultKeys is where the host keeps the keys it trusts: part of the installed image, never fetched.
const DefaultKeys = "/etc/osbc/upgrade-keys"

// host is what this run knows of the host.
type host struct {
	version string
	arch    string
}

func thisHost() host {
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	return host{version: buildinfo.Version, arch: arch}
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, thisHost())) }

func run(args []string, stdout, stderr io.Writer, h host) int {
	if len(args) == 0 || args[0] != "verify" {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-upgrade verify -iso DIR [-keys DIR]")
		return 2
	}
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	iso := fs.String("iso", "", "the mounted medium")
	keyDir := fs.String("keys", DefaultKeys, "the folder of the public keys this host trusts")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *iso == "" {
		_, _ = fmt.Fprintln(stderr, "usage: osbc-upgrade verify -iso DIR [-keys DIR]")
		return 2
	}
	keys, problems := upgrade.LoadKeys(*keyDir)
	for _, p := range problems {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", p)
	}
	if len(keys) == 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade: no key this host trusts was found: nothing can be verified")
		return 1
	}
	m, err := upgrade.Open(*iso, keys)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", err)
		return 1
	}
	if err := upgrade.CheckApplicable(m, h.version, h.arch); err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-upgrade:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "the medium is signed, its %d packages are as the manifest says, and it upgrades this host from %s to %s\n", len(m.Files), h.version, m.Version)
	return 0
}
