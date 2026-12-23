// SPDX-License-Identifier: AGPL-3.0-only

package collect

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
)

// The places where a node keeps secrets. A new one belongs here: internal/support/collect has a test that plants a secret in each, and one that every folder of the
// package under /etc is either here or in its list of those without a secret.
var (
	secretFolders = []string{
		"/etc/osbc", "/etc/osbc-api", "/etc/osbc-capture", "/etc/osbc-cdr", "/etc/osbc-ha", "/etc/osbc-ha-runtime", "/etc/osbc-i3log", "/etc/osbc-logfwd", "/etc/osbc-lost", "/etc/osbc-msrp", "/etc/osbc-siprec",
		"/run/osbc-ha-password", "/etc/kamailio", "/etc/rtpengine", "/etc/valkey", "/etc/ssh", "/var/lib/osbc/auth",
	}
	secretFiles = []string{"/var/lib/osbc/audit.key", "/var/lib/osbc-license/clock.key"}
)

const maxSecretFile = 8 << 20

// wholeSecret are the files that hold a secret and nothing else; of any other file only what a name in it calls a secret is one.
var (
	wholeSecret = regexp.MustCompile(`(?i)(cred|secret|key|token|passw|client)`)
	hashes      = regexp.MustCompile(`"(?:salt|hash)":\s*"([^"]+)"`)
	notWhole    = regexp.MustCompile(`(?i)\.(pub|crt|json|conf|cfg|js|lua|sh|list)$|_config$|^dbtext`)
)

// readSecrets reads what is looked for in every part. A place that is there and cannot be read is remembered.
func (r *run) readSecrets() {
	for _, d := range secretFolders {
		r.secretsIn(d, 0)
	}
	for _, f := range secretFiles {
		r.secretFile(f, true)
	}
}

func (r *run) secretsIn(dir string, depth int) {
	ents, err := os.ReadDir(r.path(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil || depth > 3 || len(ents) > 2000 {
		r.unread = append(r.unread, dir)
		return
	}
	for _, e := range ents {
		p := path.Join(dir, e.Name())
		switch {
		case e.IsDir():
			if p != "/etc/kamailio/dbtext" { // the tables of the routes: many, and made of the configuration
				r.secretsIn(p, depth+1)
			}
		case e.Type().IsRegular():
			r.secretFile(p, wholeSecret.MatchString(e.Name()) && !notWhole.MatchString(e.Name()))
		case e.Type()&fs.ModeSymlink != 0:
			// what it leads to is read too: a program reads its secret through it
			if b, err := os.ReadFile(r.path(p)); err == nil && len(b) <= maxSecretFile {
				r.known.AddFile(b, wholeSecret.MatchString(e.Name()) && !notWhole.MatchString(e.Name()))
			}
		}
	}
}

func (r *run) secretFile(p string, whole bool) {
	b, err := r.read(p, maxSecretFile)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		r.unread = append(r.unread, p)
		return
	}
	if strings.HasPrefix(p, "/var/lib/osbc/auth/") { // what a password or a token can be guessed with
		for _, m := range hashes.FindAllSubmatch(b, -1) {
			r.known.Add(m[1])
		}
	}
	r.known.AddFile(b, whole && !strings.Contains(string(b), "-----BEGIN CERTIFICATE"))
}
