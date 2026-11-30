// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-audit checks and reads the SBC's audit log (internal/audit): verify walks the hash chain and the checkpoint (with
// -anchor SEQ:MAC it also requires that record to be in the log, which shows a rollback), head prints the newest record's anchor to keep
// elsewhere, tail prints the newest records, keygen makes the key file the service signs the log with.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auditfwd"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run returns the exit status: 0 done, 1 the log or the key failed, 2 bad usage.
func run(args []string, stdout, stderr io.Writer) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	usage := func() int {
		out(stderr, "usage: osbc-audit verify|head|tail|keygen|segments|prune [-dir DIR] [-key-file FILE] [-n COUNT] [-anchor SEQ:MAC] [-keep SEGMENTS -yes]")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	cmd := args[0]
	if cmd != "verify" && cmd != "head" && cmd != "tail" && cmd != "keygen" && cmd != "segments" && cmd != "prune" {
		return usage()
	}
	fs := flag.NewFlagSet("osbc-audit "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", audit.DefaultDir, "the audit directory")
	keyFile := fs.String("key-file", audit.DefaultKeyFile, "the key file")
	n := fs.Int("n", 20, "tail: how many records")
	anchorFlag := fs.String("anchor", "", "verify: SEQ:MAC of a record kept elsewhere that the log must contain")
	keep := fs.Int("keep", -1, "prune: how many of the newest rotated segments to keep")
	yes := fs.Bool("yes", false, "prune: confirm that the oldest segments are removed for good")
	fwdState := fs.String("forward-state", "", "prune: the forwarder's position file (forward.state next to the audit directory by default, when it exists)")
	force := fs.Bool("force-unforwarded", false, "prune: also remove segments that were not forwarded to the collector")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return usage()
	}
	if cmd == "keygen" {
		if err := audit.GenerateKey(*keyFile); err != nil {
			out(stderr, "osbc-audit:", err)
			return 1
		}
		out(stdout, "key written to", *keyFile)
		return 0
	}
	key, err := audit.LoadKey(*keyFile)
	if err != nil {
		out(stderr, "osbc-audit:", err)
		return 1
	}
	if cmd == "segments" {
		segs, err := audit.Segments(*dir)
		if err != nil {
			out(stderr, "osbc-audit:", err)
			return 1
		}
		for _, sg := range segs {
			out(stdout, fmt.Sprintf("%s first=%d size=%d", sg.Name, sg.FirstSeq, sg.Size))
		}
		return 0
	}
	if cmd == "prune" {
		if *keep < 0 || !*yes {
			out(stderr, "osbc-audit: prune removes the oldest rotated segments for good (copy them elsewhere first, the service must be stopped): give -keep SEGMENTS and -yes")
			return 2
		}
		keepN, held, err := keepForwarded(*dir, key, *keep, *fwdState, *force)
		if err != nil {
			out(stderr, "osbc-audit:", err)
			return 1
		}
		n, err := audit.Prune(*dir, key, keepN)
		if err != nil {
			out(stderr, "osbc-audit:", err)
			return 1
		}
		msg := fmt.Sprintf("removed %d segments", n)
		if held > 0 {
			msg += fmt.Sprintf(" (%d more were kept because they were not forwarded to the collector yet; -force-unforwarded removes them too)", held)
		}
		out(stdout, msg)
		return 0
	}
	if cmd == "head" {
		rs, err := audit.Read(*dir, key, 1)
		if err != nil {
			out(stderr, "osbc-audit:", err)
			return 1
		}
		if len(rs) == 0 {
			out(stderr, "osbc-audit: the log is empty, there is no record to anchor")
			return 1
		}
		out(stdout, rs[0].Seq, rs[0].MAC)
		return 0
	}
	if cmd == "verify" {
		if *anchorFlag != "" {
			a, ok := parseAnchor(*anchorFlag)
			if !ok {
				out(stderr, "osbc-audit: -anchor must be SEQ:MAC (a record number and its 64 hexadecimal digits)")
				return 2
			}
			res, err := audit.VerifyAnchored(*dir, key, a)
			if err != nil {
				out(stderr, "osbc-audit:", err)
				return 1
			}
			out(stdout, fmt.Sprintf("ok: %d records, last %d, anchor %d found", res.Records, res.LastSeq, a.Seq))
			return 0
		}
		res, err := audit.Verify(*dir, key)
		if err != nil {
			out(stderr, "osbc-audit:", err)
			return 1
		}
		out(stdout, fmt.Sprintf("ok: %d records, last %d", res.Records, res.LastSeq))
		return 0
	}
	if *n < 1 || *n > audit.MaxRead {
		out(stderr, fmt.Sprintf("osbc-audit: -n must be 1 to %d", audit.MaxRead))
		return 2
	}
	rs, err := audit.Read(*dir, key, *n)
	if err != nil {
		out(stderr, "osbc-audit:", err)
		return 1
	}
	for _, r := range rs {
		b, err := json.Marshal(r)
		if err != nil {
			out(stderr, "osbc-audit:", err)
			return 1
		}
		out(stdout, string(b))
	}
	return 0
}

func parseAnchor(s string) (audit.Anchor, bool) {
	seq, mac, ok := strings.Cut(s, ":")
	if !ok {
		return audit.Anchor{}, false
	}
	n, err := strconv.ParseUint(seq, 10, 64)
	if err != nil || n == 0 {
		return audit.Anchor{}, false
	}
	if b, err := hex.DecodeString(mac); err != nil || len(b) != 32 {
		return audit.Anchor{}, false
	}
	return audit.Anchor{Seq: n, MAC: strings.ToLower(mac)}, true
}

// keepForwarded raises the number of segments to keep so that no segment with a record the collector has not got is removed. The position
// is read from the forwarder's file (checked against the audit key); without one nothing is held back.
func keepForwarded(dir string, key []byte, keep int, stateFile string, force bool) (keepN, held int, err error) {
	if force {
		return keep, 0, nil
	}
	if stateFile == "" {
		stateFile = filepath.Join(filepath.Dir(filepath.Clean(dir)), "forward.state")
		if _, serr := os.Lstat(stateFile); serr != nil { //nolint:gosec // beside the audit directory the operator named
			return keep, 0, nil //nolint:nilerr // no state file: forwarding is not set up
		}
	}
	acked, ok, err := auditfwd.Position(stateFile, key)
	if err != nil {
		return 0, 0, fmt.Errorf("the forwarding position cannot be trusted (%w): fix it, or give -force-unforwarded", err)
	}
	if !ok {
		acked = 0 // nothing was sent
	}
	segs, err := audit.Segments(dir)
	if err != nil {
		return 0, 0, err
	}
	forwarded := 0 // the oldest segments whose last record was sent
	for i := range segs {
		var last uint64
		if i+1 < len(segs) {
			last = segs[i+1].FirstSeq - 1
		} else {
			break // the newest segment's end is the active file's start, which Prune never removes anyway
		}
		if last > acked {
			break
		}
		forwarded++
	}
	if canRemove := len(segs) - keep; canRemove > forwarded {
		return len(segs) - forwarded, canRemove - forwarded, nil
	}
	return keep, 0, nil
}
