// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// firstApplier makes the applier of first-config (a variable for the tests).
var firstApplier = func(spool string) (cfgstore.Applier, error) {
	c := &applyspool.Client{Dir: spool}
	return c, c.Check()
}

// firstConfig commits the configuration the installer left, once, the way the management service does: checked, applied by the root helper, in the history and
// in the audit log. osbc-firstboot.service runs it before the management service starts. A node that has a configuration keeps it. The file goes when it is
// done with, so that no later start applies it again; when it cannot be applied it stays, and the next boot tries again.
func firstConfig(args []string, stdout, stderr io.Writer, usage func() int) int {
	fl := flag.NewFlagSet("osbc-api first-config", flag.ContinueOnError)
	fl.SetOutput(stderr)
	file := fl.String("file", "", "the configuration the installer left")
	state := fl.String("state-dir", defaultStateDir, "the directory of the user store and the audit log")
	keyPath := fl.String("audit-key-file", audit.DefaultKeyFile, "the audit log's key file")
	cfgDir := fl.String("config-dir", defaultConfigDir, "the directory of the configuration store")
	spool := fl.String("apply-spool", defaultSpoolDir, "the directory in which requests are left for the root helper")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 || *file == "" {
		return usage()
	}
	if err := commitFirst(*file, *state, *keyPath, *cfgDir, *spool, stdout); err != nil {
		_, _ = fmt.Fprintln(stderr, "osbc-api: the first configuration was not applied:", err)
		return 1
	}
	return 0
}

func commitFirst(file, state, keyPath, cfgDir, spool string, stdout io.Writer) error {
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the path in the unit
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errors.New("the file is not a plain file")
	}
	c, err := config.Parse(f)
	if err != nil {
		return err
	}
	st, err := openStores(state, keyPath)
	if err != nil {
		return err
	}
	defer st.close()
	if err := st.log.Ready(); err != nil {
		return err
	}
	ap, err := firstApplier(spool)
	if err != nil {
		return err
	}
	cs, err := cfgstore.Open(cfgDir, ap)
	if err != nil {
		return holdHint(err)
	}
	defer func() { _ = cs.Close() }()
	if _, ok := cs.Running(); ok {
		_, _ = fmt.Fprintln(stdout, "osbc-api: this node has a configuration already: the installer's is not used")
		return os.Remove(file)
	}
	ev := audit.Event{Actor: "host:installer", Source: "local", Action: "cli.config.first", Target: "running", Result: audit.ResultOK}
	rev, err := cs.SetCandidate(ev.Actor, cs.CandidateRevision(), c)
	var v cfgstore.Version
	if err == nil {
		v, err = cs.Commit(ev.Actor, rev, 0)
	}
	if err != nil {
		ev.Result = audit.ResultError
	} else {
		ev.Detail = map[string]string{"version": strconv.Itoa(v.N)}
	}
	if _, aerr := st.log.Append(ev); err == nil && aerr != nil {
		return fmt.Errorf("it is live, but the audit log did not take the record: %w", aerr)
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "osbc-api: the first configuration is live")
	return os.Remove(file)
}
