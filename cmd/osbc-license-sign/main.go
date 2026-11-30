// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-license-sign issues license files with a signing seed. It is a development and bench tool and is not part of the SBC image:
// the production license server (a separate repository) holds the production key. The seed is 64 hexadecimal digits in a file that only
// its owner can read.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now)) }

func readSeed(path string) (ed25519.PrivateKey, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the operator's path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must be a regular file that only its owner can read (mode 0600)", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s does not hold a 32-byte seed in hexadecimal", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// run returns 0 done, 1 failed, 2 bad usage.
func run(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	usage := func() int {
		out(stderr, "usage: osbc-license-sign pubkey -seed FILE")
		out(stderr, "       osbc-license-sign sign -seed FILE -id ID -edition enterprise|evaluation -host HOSTID|* -sessions N -features a,b [-days N | -perpetual]")
		out(stderr, "       osbc-license-sign sign2 -seed FILE -id ID -edition business|psap|evaluation|lab (-host HOSTID|* | -hosts A,B)")
		out(stderr, "                          (-sessions N | -unlimited) [-siprec-streams N|unlimited] -features a,b")
		out(stderr, "                          (-days N | -perpetual -major N -updates-days N)")
		return 2
	}
	if len(args) == 0 || (args[0] != "pubkey" && args[0] != "sign" && args[0] != "sign2") {
		return usage()
	}
	if args[0] == "sign2" {
		return sign2(args[1:], stdout, stderr, now, usage)
	}
	fs := flag.NewFlagSet("osbc-license-sign "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	seed := fs.String("seed", "", "the signing seed file")
	id := fs.String("id", "", "the license id")
	edition := fs.String("edition", license.EditionEnterprise, "enterprise or evaluation")
	host := fs.String("host", "", "the host id the license is bound to, or * for any host")
	sessions := fs.Int("sessions", 0, "concurrent sessions")
	features := fs.String("features", "core", "comma-separated features")
	days := fs.Int("days", 0, "validity in days")
	perpetual := fs.Bool("perpetual", false, "never expires")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *seed == "" {
		return usage()
	}
	priv, err := readSeed(*seed)
	if err != nil {
		out(stderr, "osbc-license-sign:", err)
		return 1
	}
	if args[0] == "pubkey" {
		out(stdout, hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
		return 0
	}
	if *id == "" || *host == "" || (*perpetual == (*days > 0)) {
		out(stderr, "osbc-license-sign: sign needs -id, -host and exactly one of -days or -perpetual")
		return 2
	}
	var fl []license.Feature
	for _, f := range strings.Split(*features, ",") {
		if f = strings.TrimSpace(f); f != "" {
			fl = append(fl, license.Feature(f))
		}
	}
	issued := now().UTC().Truncate(time.Second)
	e := license.Entitlements{Version: 1, ID: *id, Edition: *edition, HostID: license.NormalizeHostID(*host), MaxSessions: *sessions, Features: fl,
		IssuedAt: issued, Perpetual: *perpetual}
	if !*perpetual {
		e.Expires = issued.Add(time.Duration(*days) * 24 * time.Hour)
	}
	blob, err := license.Sign(priv, e)
	if err != nil {
		out(stderr, "osbc-license-sign:", err)
		return 1
	}
	out(stdout, blob)
	return 0
}

// maxDays bounds a period: ten years, far below what overflows a time.Duration.
const maxDays = 3660

// sign2 issues a v2 license (docs/LICENSE-V2.md). A mistake in the arguments is 2; a license the issuance rules refuse is 1.
func sign2(args []string, stdout, stderr io.Writer, now func() time.Time, usage func() int) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	fs := flag.NewFlagSet("osbc-license-sign sign2", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seed := fs.String("seed", "", "the signing seed file")
	id := fs.String("id", "", "the license id")
	edition := fs.String("edition", "", "business, psap, evaluation or lab")
	host := fs.String("host", "", "the host id the license is bound to, or * for any host")
	hosts := fs.String("hosts", "", "the two host ids of an HA pair, comma separated")
	sessions := fs.Int("sessions", 0, "concurrent sessions")
	unlimited := fs.Bool("unlimited", false, "unlimited sessions (psap)")
	siprec := fs.String("siprec-streams", "", "SIPREC streams: a number or unlimited")
	features := fs.String("features", "core", "comma-separated features")
	days := fs.Int("days", 0, "validity in days (a subscription)")
	perpetual := fs.Bool("perpetual", false, "never expires (needs -major and -updates-days)")
	major := fs.Int("major", 0, "perpetual: the major version the license covers")
	updates := fs.Int("updates-days", 0, "perpetual: the days of updates and support included")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *seed == "" {
		return usage()
	}
	bad := func(why string) int {
		out(stderr, "osbc-license-sign: sign2:", why)
		return 2
	}
	switch {
	case *id == "" || *edition == "":
		return bad("needs -id and -edition")
	case (*host == "") == (*hosts == ""):
		return bad("needs exactly one of -host or -hosts")
	case *perpetual == (*days > 0):
		return bad("needs exactly one of -days or -perpetual")
	case !*perpetual && (*major != 0 || *updates != 0):
		return bad("-major and -updates-days are for -perpetual")
	case *unlimited == (*sessions > 0):
		return bad("needs exactly one of -sessions or -unlimited")
	case *days < 0 || *days > maxDays || *updates < 0 || *updates > maxDays:
		return bad("-days and -updates-days are not negative and at most 3660 (ten years)")
	}
	priv, err := readSeed(*seed)
	if err != nil {
		out(stderr, "osbc-license-sign:", err)
		return 1
	}
	var fl []license.Feature
	for _, f := range strings.Split(*features, ",") {
		if f = strings.TrimSpace(f); f != "" {
			fl = append(fl, license.Feature(f))
		}
	}
	issued := now().UTC().Truncate(time.Second)
	e := license.EntitlementsV2{Version: 2, ID: *id, Edition: *edition, Features: fl, IssuedAt: issued, Perpetual: *perpetual, Major: *major}
	if *unlimited {
		e.Limits.Sessions = license.Unlimited
	} else {
		e.Limits.Sessions = license.Count(*sessions)
	}
	switch *siprec {
	case "":
	case "unlimited":
		e.Limits.SIPRECStreams = &license.Unlimited
	default:
		n, err := strconv.Atoi(*siprec)
		if err != nil || n < 0 {
			return bad("-siprec-streams is a number or unlimited")
		}
		l := license.Count(n)
		e.Limits.SIPRECStreams = &l
	}
	if *host != "" {
		e.HostID = license.NormalizeHostID(*host)
	} else {
		for _, h := range strings.Split(*hosts, ",") {
			e.HostIDs = append(e.HostIDs, license.NormalizeHostID(h))
		}
	}
	if *perpetual {
		if *updates > 0 {
			u := issued.Add(time.Duration(*updates) * 24 * time.Hour)
			e.UpdatesUntil = &u
		}
	} else {
		x := issued.Add(time.Duration(*days) * 24 * time.Hour)
		e.Expires = &x
	}
	blob, err := license.SignV2(priv, e)
	if err != nil {
		out(stderr, "osbc-license-sign:", err)
		return 1
	}
	out(stdout, blob)
	return 0
}
