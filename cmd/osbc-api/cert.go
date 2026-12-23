// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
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
	if uid == 0 { // root works for the service, which refuses a key that is not its own
		var err error
		if uid, err = uidOf(serviceUser); err != nil {
			return fail(err)
		}
	}
	names, err := certNames(*cfgDir, *extra, func(note string) { out(stderr, "osbc-api:", note) })
	if err != nil {
		return fail(err)
	}
	if sub == "check" {
		if err := checkCert(certFile, *keyFile, uid, names, time.Now()); err != nil {
			return fail(err)
		}
		out(stdout, "the certificate and the key are a pair, and the certificate is valid for", names.String())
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

// certNames are the addresses of the management link in the running configuration (the management address of the pair among them) and the extra names.
func certNames(cfgDir, extra string, note func(string)) (mgmtcert.Names, error) {
	var n mgmtcert.Names
	for _, s := range strings.Split(extra, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if err := n.Add(s); err != nil {
			return n, fmt.Errorf("-name: %w", err)
		}
	}
	c, err := runningConfig(cfgDir)
	switch {
	case err != nil && len(n.DNS)+len(n.IPs) == 0:
		return n, fmt.Errorf("%w: give the names and addresses with -name", err)
	case err != nil:
		note(err.Error() + ": only the names given with -name are used")
		return n, nil //nolint:nilerr // the names that were given are enough, and the operator is told
	}
	addrs := c.ManagementAddresses()
	if len(addrs) == 0 {
		if len(n.DNS)+len(n.IPs) == 0 {
			return n, errors.New("the running configuration has no management link: give the names and addresses with -name")
		}
		note("the running configuration has no management link: give the address of -listen with -name")
	}
	for _, a := range addrs {
		if err := n.Add(a); err != nil {
			return n, err
		}
	}
	return n, nil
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

// checkCert says why the service, or a client that uses one of the names, would refuse the certificate.
func checkCert(certFile, keyFile string, uid int, names mgmtcert.Names, now time.Time) error {
	key, err := mgmtcert.ReadKey(keyFile, uid)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(certFile) //nolint:gosec // the operator's path
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return fmt.Errorf("%s does not start with a PEM certificate", certFile)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return fmt.Errorf("%s cannot be read as a certificate", certFile)
	}
	pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	switch {
	case !ok || !pub.Equal(c.PublicKey):
		return errors.New("the certificate and the key do not make a pair (the certificate of the node comes first in the file)")
	case now.Before(c.NotBefore):
		return fmt.Errorf("the certificate is not valid before %s", c.NotBefore.UTC().Format(time.RFC3339))
	case now.After(c.NotAfter):
		return fmt.Errorf("the certificate ended %s", c.NotAfter.UTC().Format(time.RFC3339))
	}
	if m := mgmtcert.Missing(c, names); len(m) > 0 {
		return fmt.Errorf("the certificate does not name %s", strings.Join(m, ", "))
	}
	return nil
}
