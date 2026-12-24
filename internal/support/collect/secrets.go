// SPDX-License-Identifier: AGPL-3.0-only

package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
)

// The places where a node keeps secrets. A new folder of the product belongs here, or to the test's list of those that hold none: a test finds every folder that the
// packaging and the programs name.
var (
	// wholeFolders hold files with a secret and nothing else, whatever a person called them: every file is looked for as a whole, but those of settings.
	wholeFolders = []string{"/etc/osbc-api", "/etc/osbc-capture", "/etc/osbc-ha", "/etc/osbc-logfwd", "/etc/osbc-snmp-keys", "/run/osbc-ha-password"}
	// settings are the files in them that a program of the product writes: only what a name in them calls a secret is one.
	settings = map[string]bool{"/etc/osbc-api/alarms.json": true, "/etc/osbc-api/osbc-api.conf": true, "/etc/osbc-logfwd/logship.json": true}

	// secretFolders hold settings and keys that the product or a package names: a file is a whole secret when its name says so.
	secretFolders = []string{
		"/etc/osbc", "/etc/osbc-cdr", "/etc/osbc-ha-runtime", "/etc/osbc-i3log", "/etc/osbc-lost", "/etc/osbc-msrp", "/etc/osbc-siprec", "/etc/osbc-snmp",
		"/etc/kamailio", "/etc/rtpengine", "/etc/valkey", "/etc/ssh", "/var/lib/osbc/auth",
	}
	secretFiles = []string{"/var/lib/osbc/audit.key", "/var/lib/osbc-license/clock.key"}

	// naming are the documents whose fields with names that end in _file name files anywhere.
	naming = []string{"/etc/osbc-api/alarms.json", "/var/lib/osbc/sso.json", "/etc/osbc-logfwd/logship.json"}
)

const (
	maxSecretFile = 8 << 20
	maxFiles      = 2000 // in a folder
)

var (
	wholeSecret = regexp.MustCompile(`(?i)(cred|secret|key|token|passw|client)`)
	hashes      = regexp.MustCompile(`"(?:salt|hash)":\s*"([^"]+)"`)
	notWhole    = regexp.MustCompile(`(?i)\.(pub|crt|json|conf|cfg|js|lua|sh|list)$|_config$|^dbtext`)
	// argument is a file with a secret that is named to a program (-syslog-key FILE)
	argument = regexp.MustCompile(`-[\w-]*(?:key|token|secret|passw|cred)[\w-]*[ =]+["']?(/[^\s"']+)`)
)

func (r *run) missed(p string) {
	if !slices.Contains(r.unread, p) {
		r.unread = append(r.unread, p)
	}
}

// readSecrets reads what is looked for in every part. A place that is not there holds nothing; one that is there and cannot be read is remembered.
func (r *run) readSecrets() {
	r.known.Exists = func(p string) bool {
		_, err := os.Stat(r.path(path.Clean(p)))
		return err == nil
	}
	for _, d := range wholeFolders {
		r.secretsIn(d, 0, func(p string) bool { return !settings[p] })
	}
	for _, d := range secretFolders {
		r.secretsIn(d, 0, func(p string) bool {
			return wholeSecret.MatchString(path.Base(p)) && !notWhole.MatchString(path.Base(p))
		})
	}
	for _, f := range secretFiles {
		r.secretFile(f, true)
	}
	r.namedFiles()
}

func (r *run) secretsIn(dir string, depth int, whole func(p string) bool) {
	d, err := os.OpenFile(r.path(dir), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		r.missed(dir)
		return
	}
	defer func() { _ = d.Close() }()
	ents, err := d.ReadDir(maxFiles + 1)
	if err != nil && !errors.Is(err, io.EOF) || depth > 3 || len(ents) > maxFiles {
		r.missed(dir)
		return
	}
	for _, e := range ents {
		p := path.Join(dir, e.Name())
		switch {
		case p == "/etc/kamailio/dbtext": // the tables of the routes: many, and made of the configuration
		case e.IsDir():
			r.secretsIn(p, depth+1, whole)
		default: // a link too, and what is no file is said
			r.secretFile(p, whole(p))
		}
	}
}

func (r *run) secretFile(p string, whole bool) {
	b, err := r.readThrough(p, maxSecretFile)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		r.missed(p)
		return
	}
	if strings.HasPrefix(p, "/var/lib/osbc/auth/") { // what a password or a token can be guessed with
		for _, m := range hashes.FindAllSubmatch(b, -1) {
			r.known.Add(m[1])
		}
	}
	if whole && len(bytes.TrimSpace(b)) == 0 { // it is being written: what it held or will hold is not known
		r.missed(p)
	}
	r.known.AddFile(b, whole && !strings.Contains(string(b), "-----BEGIN CERTIFICATE"))
}

// namedFiles reads the files with secrets that the settings name, wherever they are, and the addresses of the webhooks.
func (r *run) namedFiles() {
	for _, p := range naming {
		b, err := r.readThrough(p, maxSecretFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		r.namedIn(p, b, err)
	}
	h, err := cfgstore.ReadHistory(r.path(configDir))
	switch {
	case errors.Is(err, cfgstore.ErrNoRunning) || errors.Is(err, fs.ErrNotExist):
	case err != nil:
		r.missed(configDir)
	default:
		for _, d := range []string{h.Running, h.Candidate} {
			if d != "" {
				b, err := cfgstore.ReadDocument(r.path(configDir), d)
				r.namedIn(configDir, b, err)
			}
		}
	}
	if b, err := r.readThrough("/etc/osbc-api/osbc-api.conf", maxSecretFile); err == nil {
		for _, m := range argument.FindAllSubmatch(b, -1) {
			r.secretFile(string(m[1]), true)
		}
	}
}

func (r *run) namedIn(p string, b []byte, err error) {
	var doc any
	if err == nil {
		err = json.Unmarshal(b, &doc)
	}
	if err != nil {
		r.missed(p)
		return
	}
	r.walk("", doc)
}

func (r *run) walk(name string, v any) {
	switch v := v.(type) {
	case map[string]any:
		if u, ok := v["url"].(string); ok && v["type"] == "webhook" {
			r.known.AddAddress(u)
		}
		for n, x := range v {
			r.walk(n, x)
		}
	case []any:
		for _, x := range v {
			r.walk(name, x)
		}
	case string:
		if (strings.HasSuffix(name, "_file") || strings.HasSuffix(name, "_files")) && strings.HasPrefix(v, "/") {
			r.secretFile(path.Clean(v), true)
		}
	}
}
