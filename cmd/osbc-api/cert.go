// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/mgmtcert"
)

const (
	defaultCertFile = "/etc/osbc-api/api.crt"
	defaultKeyFile  = "/etc/osbc-api/api.key"
	serviceUser     = "osbc"
)

// certCommand is what the host's operator uses for the certificate of the web interface and the API: a signing request or a self-signed certificate that names
// the node and the management address of its pair, and a check of a certificate before the service is started with it. It reads the running configuration beside
// the running service, changes no file (it only makes a private key where there is none), and prints nothing secret.
func certCommand(args []string, stdout, stderr io.Writer, usage func() int) int {
	out := func(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }
	if len(args) == 0 {
		return usage()
	}
	sub := args[0]
	if sub != "request" && sub != "self-signed" && sub != "check" {
		return usage()
	}
	fs := flag.NewFlagSet("osbc-api cert "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	certFile := defaultCertFile
	if sub == "check" {
		fs.StringVar(&certFile, "cert", defaultCertFile, "the certificate to check (PEM)")
	}
	keyFile := fs.String("key", defaultKeyFile, "the private key (PEM, mode 0600); request and self-signed make it when there is none")
	extra := fs.String("name", "", "more DNS names and IP addresses, separated by commas")
	cfgDir := fs.String("config-dir", defaultConfigDir, "the directory of the configuration store")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return usage()
	}
	fail := func(err error) int {
		out(stderr, "osbc-api:", err)
		return 1
	}
	uid := os.Geteuid()
	var service *account // who has to read what root installs
	if uid == 0 {        // root works for the service, which refuses a key that is not its own
		a, err := accountOfService()
		if err != nil {
			return fail(err)
		}
		uid, service = a.uid, &a
	}
	names, unread, err := certNames(*cfgDir, *extra, func(note string) { out(stderr, "osbc-api:", note) })
	if err != nil {
		return fail(err)
	}
	if sub == "check" {
		warnings, err := checkCert(certFile, *keyFile, uid, names, time.Now())
		if err != nil {
			return fail(err)
		}
		for _, w := range warnings {
			out(stderr, "osbc-api: warning:", w)
		}
		if service != nil {
			if err := service.canReadIn(filepath.Dir(defaultCertFile), certFile); err != nil {
				return fail(err)
			}
		}
		const good = "the certificate and the key are a pair, and the certificate is valid for"
		if errors.Is(unread, cfgstore.ErrNoRunning) { // the first installation: nothing is committed yet
			out(stdout, good, names.String()+"; there is no running configuration yet to compare it with, so only the names given with -name were checked")
			return 0
		}
		if unread != nil {
			return fail(fmt.Errorf("the certificate is right for the names given, but whether it names the management address of the pair was not checked: %w", unread))
		}
		out(stdout, good, names.String())
		return 0
	}
	if host, err := os.Hostname(); err == nil && !strings.HasPrefix(host, "localhost") {
		if err := names.Add(host); err != nil {
			out(stderr, "osbc-api: the name of this host is left out:", err)
		}
	}
	key, made, err := mgmtcert.Key(*keyFile, uid)
	if err != nil {
		return fail(err)
	}
	var b []byte
	if sub == "request" {
		b, err = mgmtcert.Request(names, key)
	} else {
		b, err = mgmtcert.SelfSigned(names, key, time.Now())
	}
	if err != nil {
		return fail(err)
	}
	if made {
		out(stderr, "osbc-api: a new private key was made in", *keyFile)
	}
	out(stderr, "osbc-api: names:", names.String())
	if _, err := stdout.Write(b); err != nil {
		return fail(err)
	}
	return 0
}

// certNames are the addresses of the management link in the running configuration (the management address of the pair among them) and the extra names. With extra
// names a configuration that cannot be read is no failure: unread is why, and the operator is told.
func certNames(cfgDir, extra string, note func(string)) (n mgmtcert.Names, unread, err error) {
	for _, s := range strings.Split(extra, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if err := n.Add(s); err != nil {
			return n, nil, fmt.Errorf("-name: %w", err)
		}
	}
	given := len(n.DNS)+len(n.IPs) > 0
	c, unread := runningConfig(cfgDir)
	if unread != nil {
		if !given {
			return n, unread, fmt.Errorf("%w: give the names and addresses with -name", unread)
		}
		note(unread.Error() + ": only the names given with -name are used")
		return n, unread, nil
	}
	addrs := c.ManagementAddresses()
	if len(addrs) == 0 {
		if !given {
			return n, nil, errors.New("the running configuration has no management link: give the names and addresses with -name")
		}
		note("the running configuration has no management link: give the address of -listen with -name")
	}
	for _, a := range addrs {
		if err := n.Add(a); err != nil {
			return n, nil, err
		}
	}
	return n, nil, nil
}

// runningConfig reads the running configuration without opening the store, which the service holds.
func runningConfig(dir string) (config.Config, error) {
	doc, err := cfgstore.ReadRunningDocument(dir)
	if err != nil {
		return config.Config{}, err
	}
	c, err := config.Parse(bytes.NewReader(doc))
	if err != nil { // the reason may quote the document
		return config.Config{}, errors.New("the running configuration cannot be read by this version")
	}
	return c, nil
}

// checkCert says why the service, or a client that uses one of the names, would refuse the certificate. The dates of the certificates after the first are warnings: a
// client that finds another way to an authority it trusts does not mind them.
func checkCert(certFile, keyFile string, uid int, names mgmtcert.Names, now time.Time) (warnings []string, err error) {
	b, err := os.ReadFile(certFile) //nolint:gosec // the operator's path
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	chain, err := mgmtcert.Pair(b, keyFile, uid)
	if err != nil {
		return nil, err
	}
	for i, c := range chain {
		why := ""
		switch {
		case i > 0 && mgmtcert.IsRoot(c):
		case now.Before(c.NotBefore):
			why = fmt.Sprintf("certificate %d of the file is not valid before %s", i+1, c.NotBefore.UTC().Format(time.RFC3339))
		case now.After(c.NotAfter):
			why = fmt.Sprintf("certificate %d of the file ended %s", i+1, c.NotAfter.UTC().Format(time.RFC3339))
		}
		switch {
		case why != "" && i == 0:
			return nil, errors.New(why)
		case why != "":
			warnings = append(warnings, why+": clients may refuse the connection; leave it out of the file when they do not need it")
		}
	}
	if m := mgmtcert.Missing(chain[0], names); len(m) > 0 {
		return nil, fmt.Errorf("the certificate does not name %s", strings.Join(m, ", "))
	}
	return warnings, nil
}

// account is a user of the host with its groups.
type account struct {
	uid  int
	gids []int
}

// accountOfService is a variable for the tests: a machine that builds the SBC does not have its user.
var accountOfService = func() (account, error) { return accountOf(serviceUser) }

func accountOf(name string) (account, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return account{}, err
	}
	a := account{}
	if a.uid, err = strconv.Atoi(u.Uid); err != nil {
		return account{}, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return account{}, err
	}
	for _, s := range ids {
		if g, err := strconv.Atoi(s); err == nil {
			a.gids = append(a.gids, g)
		}
	}
	return a, nil
}

// may says whether the mode lets the account do what the bit asks (4 read, 1 search a folder) with a file of that owner and group.
func (a account) may(bit, mode os.FileMode, uid, gid int) bool {
	switch {
	case uid == a.uid:
		return mode&(bit<<6) != 0
	case slices.Contains(a.gids, gid):
		return mode&(bit<<3) != 0
	}
	return mode&bit != 0
}

// canReadIn says why the account cannot read the file, when it is in the folder: root can read what a redirect left closed to everyone else, and the service then
// does not start. A file elsewhere is not installed yet, and is not judged.
func (a account) canReadIn(dir, file string) error {
	abs, err := filepath.Abs(file)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(abs, dir+"/") {
		return nil
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return err
	}
	bit := os.FileMode(4)
	for p := real; ; p, bit = filepath.Dir(p), 1 { // the file, then every folder above it
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || !a.may(bit, fi.Mode().Perm(), int(st.Uid), int(st.Gid)) {
			return fmt.Errorf("the user of the service cannot read %s (%s, mode %04o): install it with mode 0644", file, p, fi.Mode().Perm())
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}
