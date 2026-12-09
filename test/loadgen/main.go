// SPDX-License-Identifier: AGPL-3.0-only

// Command loadgen loads an SBC with calls and measures what it carries. It plays both ends on one machine: the caller
// sends INVITEs to the SBC, and the trunk (which the SBC must have configured as a trunk) answers them. With media on,
// both send G.711 audio through the SBC, as RTP or as SRTP (-srtp). It is a test tool and is not part of the SBC image. See docs/LOADTEST.md.
//
// Exit status: 0 every call worked and every stream heard something; 1 not so; 2 the generator could not be started.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	maxRate       = 10000
	maxConcurrent = 100000
	// one stream of G.711 at 20 ms on Ethernet: 200 bytes of IP and 38 of frame, preamble and gap, 50 times a second
	streamBytes       = 200 + 38
	streamBitsPerByte = 8 * 50
)

var numberPattern = regexp.MustCompile(`^\+?[0-9*#]{1,32}$`)

func parseFlags(args []string, errOut io.Writer) (cfg Config, asJSON bool, err error) {
	fs := flag.NewFlagSet("loadgen", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var sbc, local, also, secure, suite string

	fs.StringVar(&sbc, "sbc", "", "address the SBC listens on, IP or IP:port (required)")
	fs.StringVar(&local, "local", "", "this host's IP address, which the SBC has as a trunk (required)")
	fs.StringVar(&also, "sbc-also", "", "other addresses of the SBC (signalling or media), comma separated")
	fs.IntVar(&cfg.CallerPort, "caller-port", 5070, "UDP port of the caller side")
	fs.IntVar(&cfg.TrunkPort, "trunk-port", 5080, "UDP port of the trunk side")
	fs.StringVar(&cfg.Number, "number", "", "called number, one the SBC routes to this trunk (required)")
	fs.Float64Var(&cfg.CPS, "cps", 10, "new calls per second")
	fs.IntVar(&cfg.Concurrent, "concurrent", 100, "target of concurrent calls, never exceeded")
	fs.DurationVar(&cfg.Hold, "hold", 30*time.Second, "how long a call is held")
	fs.DurationVar(&cfg.Jitter, "jitter", 0, "the hold time of each call varies by up to this much either way")
	fs.DurationVar(&cfg.Duration, "duration", 0, "start calls for this long (calls then run out their hold time)")
	fs.IntVar(&cfg.Calls, "calls", 0, "start this many calls (with -duration, whichever ends first)")
	fs.BoolVar(&cfg.Media, "media", true, "send and check G.711 audio")
	fs.StringVar(&secure, "srtp", "off", "SRTP with SDES keys: off, caller (the caller leg only) or both (legs)")
	fs.StringVar(&suite, "srtp-trunk-suite", suiteSHA1_80.name, "suite the trunk answers with when -srtp both: "+suiteSHA1_80.name+" or "+suiteSHA1_32.name)
	fs.IntVar(&cfg.Senders, "senders", 0, "goroutines that send the audio (batched: as many receive it); 0 chooses")
	fs.StringVar(&cfg.IO, "io", "auto", "how audio is carried: batch (Linux, CAP_NET_RAW), socket (one system call a packet) or auto")
	fs.DurationVar(&cfg.Drain, "drain", 500*time.Millisecond, "silence before the BYE, for audio still on its way")
	fs.DurationVar(&cfg.T1, "t1", 500*time.Millisecond, "SIP timer T1; a transaction is given up after 64 of them")
	fs.DurationVar(&cfg.SetupTimeout, "setup-timeout", time.Minute, "a call still ringing after this is cancelled")
	fs.BoolVar(&asJSON, "json", false, "write the report as JSON")
	if err := fs.Parse(args); err != nil {
		return cfg, false, err
	}
	bad := func(format string, a ...any) (Config, bool, error) { return cfg, false, fmt.Errorf(format, a...) }
	if fs.NArg() > 0 {
		return bad("unexpected argument %q", fs.Arg(0))
	}
	if cfg.SBC, err = netip.ParseAddrPort(sbc); err != nil {
		a, err := netip.ParseAddr(sbc)
		if err != nil {
			return bad("-sbc must be an IP address, with or without a port: %q", sbc)
		}
		cfg.SBC = netip.AddrPortFrom(a, 5060)
	}
	if cfg.IO != "auto" && cfg.IO != "batch" && cfg.IO != "socket" {
		return bad("-io must be auto, batch or socket: %q", cfg.IO)
	}
	switch secure {
	case "off":
	case "caller", "both":
		cfg.SRTP = secure
	default:
		return bad("-srtp must be off, caller or both: %q", secure)
	}
	cfg.TrunkSuite = suiteNamed(suite)
	if cfg.TrunkSuite == nil || cfg.TrunkSuite != suiteSHA1_80 && cfg.SRTP != "both" {
		return bad("-srtp-trunk-suite is %s or %s, and needs -srtp both", suiteSHA1_80.name, suiteSHA1_32.name)
	}
	cfg.LocalIP, err = netip.ParseAddr(local)
	switch {
	case err != nil || cfg.LocalIP.IsUnspecified() || cfg.LocalIP.IsMulticast() || cfg.LocalIP.Zone() != "":
		return bad("-local must be one IP address of this host: %q", local)
	case cfg.SBC.Port() == 0 || cfg.LocalIP.Is4() != cfg.SBC.Addr().Is4():
		return bad("-sbc needs a port and the same address family as -local")
	case !numberPattern.MatchString(cfg.Number):
		return bad("-number must be digits (with an optional +): %q", cfg.Number)
	case !(cfg.CPS > 0 && cfg.CPS <= maxRate): // also refuses NaN
		return bad("-cps must be over 0 and at most %d", maxRate)
	case cfg.Concurrent < 1 || cfg.Concurrent > maxConcurrent:
		return bad("-concurrent must be 1 to %d", maxConcurrent)
	case cfg.Hold <= 0 || cfg.Hold > 24*time.Hour || cfg.Jitter < 0 || cfg.Jitter > cfg.Hold:
		return bad("-hold must be over 0 and at most 24h, and -jitter at most -hold")
	case cfg.Calls < 0 || cfg.Duration < 0 || cfg.Calls == 0 && cfg.Duration == 0:
		return bad("give -calls or -duration")
	case cfg.CallerPort < 1 || cfg.CallerPort > 65535 || cfg.TrunkPort < 1 || cfg.TrunkPort > 65535 || cfg.CallerPort == cfg.TrunkPort:
		return bad("-caller-port and -trunk-port must be two different ports")
	case cfg.T1 < time.Millisecond || cfg.T1 > 10*time.Second || cfg.Drain < 0 || cfg.SetupTimeout <= 0 || cfg.Senders < 0 || cfg.Senders > 1024:
		return bad("-t1, -drain, -setup-timeout or -senders is out of range")
	}
	if also != "" {
		for _, s := range strings.Split(also, ",") {
			a, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil {
				return bad("-sbc-also: %q is not an IP address", s)
			}
			cfg.AlsoFrom = append(cfg.AlsoFrom, a)
		}
	}
	return cfg, asJSON, nil
}

// planNotes warns about a run that cannot test what it seems to ask for.
func planNotes(c Config) []string {
	var notes []string
	reached := c.CPS * c.Hold.Seconds()
	if reached < float64(c.Concurrent) {
		notes = append(notes, fmt.Sprintf("the target of %d concurrent calls is never reached: %g calls a second held %v are about %.0f",
			c.Concurrent, c.CPS, c.Hold, reached))
	}
	// the SBC's interface receives two streams a call, one from each leg, and sends two; SRTP adds its tag to each
	callerBytes, trunkBytes := streamBytes, streamBytes
	if c.SRTP != "" {
		callerBytes += suiteSHA1_80.tagLen
	}
	if c.SRTP == "both" && c.TrunkSuite != nil {
		trunkBytes += c.TrunkSuite.tagLen
	}
	perCall := float64((callerBytes + trunkBytes) * streamBitsPerByte)
	if gbit := min(reached, float64(c.Concurrent)) * perCall / 1e9; c.Media && gbit > 0.9 {
		notes = append(notes, fmt.Sprintf("this audio needs %.2f Gbit/s each way: a 1 GbE link carries about %d of these calls, and loss beyond that is the link's",
			gbit, int(1e9/perCall)/100*100))
	}
	if c.SRTP == "both" && c.TrunkSuite != suiteSHA1_32 {
		notes = append(notes, "the same suite on both legs: an SBC with RTPEngine passes the keys on and forwards the audio without decrypting it; "+
			"to make it decrypt and encrypt, use -srtp-trunk-suite "+suiteSHA1_32.name)
	}
	return notes
}

func realMain(ctx context.Context, args []string, out, errOut io.Writer) int {
	cfg, asJSON, err := parseFlags(args, errOut)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "loadgen:", err)
		return 2
	}
	g, err := newGenerator(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "loadgen:", err)
		return 2
	}
	defer g.close()
	if g.ioNote != "" {
		_, _ = fmt.Fprintln(errOut, "note:", g.ioNote)
	}
	for _, n := range planNotes(cfg) {
		_, _ = fmt.Fprintln(errOut, "note:", n)
	}
	r := g.run(ctx)
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			_, _ = fmt.Fprintln(errOut, "loadgen:", err)
			return 2
		}
	} else {
		r.WriteText(out)
	}
	if !r.OK() {
		return 1
	}
	return 0
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// the first signal hangs up the calls and reports; a second one ends the program
	context.AfterFunc(ctx, stop)
	code := realMain(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
