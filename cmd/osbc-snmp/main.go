// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-snmp is the SNMP side of the SBC.
//
//	osbc-snmp mibs -dir DIR [-release]
//
// mibs writes the MIB modules, with the enterprise number of this build, into a folder (the installer medium, the package, docs). With -release it refuses the
// number that is reserved for documentation.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run returns the exit status: 0 done, 1 failed, 2 bad usage.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "mibs" {
		return mibs(args[1:], pen.Number, stdout, stderr)
	}
	return usage(stderr)
}

func usage(w io.Writer) int {
	_, _ = fmt.Fprintln(w, "usage: osbc-snmp mibs -dir DIR [-release]")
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
