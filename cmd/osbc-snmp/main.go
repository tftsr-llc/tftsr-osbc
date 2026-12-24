// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-snmp is the SNMP side of the SBC.
//
//	osbc-snmp run [-config FILE]
//	osbc-snmp check [-config FILE]
//	osbc-snmp mibs -dir DIR [-release]
//
// run answers read requests over SNMPv3 (docs/MONITORING.md). It runs as a user of its own and reads three things: its configuration, the state the management service
// writes for it, and the host. check says whether the configuration can be used.
//
// mibs writes the MIB modules, with the enterprise number of this build, into a folder (the installer medium, the package, docs). With -release it refuses the
// number that is reserved for documentation.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
	"github.com/tftsr-llc/tftsr-osbc/internal/snmpagent"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr)) //nolint:gocritic // the signals end with the process
}

// run returns the exit status: 0 done, 1 failed, 2 bad usage or a configuration that cannot be used (starting again does not help).
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usage(stderr)
	}
	switch args[0] {
	case "mibs":
		return mibs(args[1:], pen.Number, stdout, stderr)
	case "run", "check":
		return serve(ctx, args[0] == "check", args[1:], stdout, stderr)
	}
	return usage(stderr)
}

func serve(ctx context.Context, check bool, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("osbc-snmp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("config", snmpagent.ConfigFile, "the configuration")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	c, err := snmpagent.ReadConfig(*file)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-snmp:", err)
		return 2
	}
	if check {
		_, _ = fmt.Fprintln(stdout, "the configuration can be used")
		return 0
	}
	err = snmpagent.Run(ctx, snmpagent.Options{Config: c, Engine: snmpagent.EngineFile, State: snmpagent.SnapshotFile, Status: snmpagent.StatusFile, Root: "/", Synced: license.DefaultSynced,
		Logf: func(f string, a ...any) { _, _ = fmt.Fprintf(stdout, "osbc-snmp: "+f+"\n", a...) }})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-snmp:", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) int {
	_, _ = fmt.Fprintln(w, "usage: osbc-snmp run|check [-config FILE]\n       osbc-snmp mibs -dir DIR [-release]")
	return 2
}

func mibs(args []string, number string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("osbc-snmp mibs", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "the folder to write the modules into")
	release := fs.Bool("release", false, "refuse the enterprise number that is reserved for documentation")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *dir == "" {
		return usage(stderr)
	}
	if *release && number == pen.Documentation {
		_, _ = fmt.Fprintf(stderr, "osbc-snmp: the enterprise number %s is reserved for documentation (RFC 5612): a release needs the product's own number from IANA in internal/pen/pen.go\n", number)
		return 1
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil { //nolint:gosec // public files
		_, _ = fmt.Fprintln(stderr, "osbc-snmp:", err)
		return 1
	}
	for _, m := range mib.Modules() {
		text, err := mib.Text(m.Name, pen.Arc+"."+number)
		if err == nil {
			err = os.WriteFile(filepath.Join(*dir, m.File()), []byte(text), 0o644) //nolint:gosec // public files
		}
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-snmp:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, m.File())
	}
	return 0
}
