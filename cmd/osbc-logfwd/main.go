// SPDX-License-Identifier: AGPL-3.0-only

// Command osbc-logfwd ships the systemd journal to an OpenTelemetry collector as OTLP logs (internal/logfwd, docs/MONITORING.md). It runs as a service of its own
// (osbc-logfwd.service, a user of its own in the group systemd-journal), configured by /etc/osbc-logfwd/logship.json, and does nothing without that file.
//
//	osbc-logfwd [run]   [-config FILE] [-state DIR]   ship the journal until stopped
//	osbc-logfwd check   [-config FILE]                check the configuration and the files it names (no network)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/logfwd"
)

// geteuid is os.Geteuid; the tests change it (CI runs them as root).
var geteuid = os.Geteuid

const (
	defaultConfig = "/etc/osbc-logfwd/logship.json"
	defaultState  = "/var/lib/osbc-logfwd"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	rc := realMain(ctx, os.Args[1:], os.Stdout, os.Stderr, logfwd.Options{})
	stop()
	os.Exit(rc)
}

func usage(stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "usage: osbc-logfwd [run] [-config FILE] [-state DIR]\n       osbc-logfwd check [-config FILE]")
	return 2
}

func realMain(ctx context.Context, args []string, stdout, stderr io.Writer, opt logfwd.Options) int {
	cmd := "run"
	if len(args) > 0 && (args[0] == "run" || args[0] == "check") {
		cmd, args = args[0], args[1:]
	} else if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		return usage(stderr)
	}
	fs := flag.NewFlagSet("osbc-logfwd "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", defaultConfig, "the configuration file")
	state := fs.String("state", stateDir(), "the directory that holds the saved position and the status")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usage(stderr)
	}
	cfg, err := logfwd.LoadConfig(*cfgPath)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-logfwd:", err)
		return 1
	}
	if cmd == "check" {
		// the client is built as the service builds it: the certificates, the key and the token are read and checked
		if _, err := alarm.NewOTLP(alarm.OTLPConfig{URL: cfg.URL, ServerName: cfg.ServerName, CAFile: cfg.CAFile, CertFile: cfg.CertFile, KeyFile: cfg.KeyFile, BearerFile: cfg.BearerFile}); err != nil {
			_, _ = fmt.Fprintln(stderr, "osbc-logfwd:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "osbc-logfwd: the configuration is valid")
		return 0
	}
	if geteuid() == 0 {
		_, _ = fmt.Fprintln(stderr, "osbc-logfwd: it does not run as root: the unit runs it as the user osbc-logfwd (a state file of root would stop the service)")
		return 1
	}
	opt.StateDir, opt.Version = *state, buildinfo.Version
	if opt.Logf == nil {
		opt.Logf = func(format string, a ...any) { _, _ = fmt.Fprintf(stderr, format+"\n", a...) } // to the journal, by the unit
	}
	if err := logfwd.Run(ctx, cfg, opt); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintln(stderr, "osbc-logfwd:", err)
		return 1
	}
	return 0
}

// stateDir is the directory systemd made for the service (STATE_DIRECTORY), or the default.
func stateDir() string {
	if d := os.Getenv("STATE_DIRECTORY"); d != "" {
		return filepath.Clean(d)
	}
	return defaultState
}
