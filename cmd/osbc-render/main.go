// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-render turns an OSBC configuration document into the Kamailio files and installs them.
//
//	osbc-render -config /etc/osbc/osbc.json -root /
//
// It validates first and writes nothing for an invalid configuration. -root is required (use / on the SBC)
// so a mistyped invocation can never write into the system directories by default. After a run that
// changed files, test them with `kamailio -M 144 -c -f /etc/kamailio/kamailio.cfg` and restart Kamailio.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run returns the exit status: 0 done, 1 the configuration or the install failed, 2 bad usage.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	fs := flag.NewFlagSet("osbc-render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "configuration file, or - for standard input")
	root := fs.String("root", "", "directory to install under (/ on the SBC)")
	dry := fs.Bool("dry-run", false, "render and validate, list the files, write nothing")
	repair := fs.Bool("repair-state", false, "only make the quiesce state under -root one the signalling service can start on (run by its unit)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *repair {
		if *root == "" || *cfgPath != "" || fs.NArg() != 0 {
			out(stderr, "usage: osbc-render -repair-state -root DIR")
			return 2
		}
		replaced, err := deploy.RepairState(*root)
		if err != nil {
			out(stderr, "osbc-render:", err)
			return 1
		}
		if replaced {
			out(stderr, "osbc-render: the quiesce state was damaged and is replaced: the SBC takes calls. Quiesce it again if that was meant.")
		}
		return 0
	}
	if *cfgPath == "" || *root == "" || fs.NArg() != 0 {
		out(stderr, "usage: osbc-render -config FILE|- -root DIR [-dry-run]")
		return 2
	}

	in := stdin
	if *cfgPath != "-" {
		f, err := os.Open(*cfgPath)
		if err != nil {
			out(stderr, "osbc-render:", err)
			return 1
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	cfg, err := config.Parse(in)
	if err != nil {
		out(stderr, "osbc-render:", err)
		return 1
	}
	files, err := render.Kamailio(cfg)
	if err != nil {
		out(stderr, "osbc-render:", err)
		return 1
	}
	for _, w := range append(cfg.Warnings(), cfg.KeptCallsWarning(0)...) { // how many calls the license allows is not known here
		out(stderr, "osbc-render: "+w.Level+":", w)
	}
	if *dry {
		names := make([]string, 0, len(files))
		for n := range files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			out(stdout, "would install", n)
		}
		return 0
	}
	if err := deploy.CheckKeyFiles(*root, cfg); err != nil {
		out(stderr, "osbc-render:", err)
		return 1
	}
	changed, err := deploy.Install(*root, files)
	if err != nil {
		out(stderr, "osbc-render:", err)
		return 1
	}
	if len(changed) == 0 {
		out(stdout, "no change")
	}
	for _, n := range changed {
		out(stdout, "installed", n)
		if n == "rtpengine.conf" {
			out(stdout, "note: the media relay reads its interfaces when it starts: restart rtpengine to use the new ones")
		}
		if n == "journal-retention-days" {
			out(stdout, "note: journald reads its configuration when it starts (SIGHUP does not), and the unit makes the drop-in from the number: systemctl start osbc-journal-retention.service to use the new retention")
		}
	}
	return 0
}
