// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
)

// ---- the audit log to a collector ----------------------------------------------------------------

// The files of the collector, and what the arguments of the management service call them.
var collectorFiles = []struct{ arg, option, file, owner string }{
	{"ca", "-syslog-ca", "/etc/osbc-api/audit-collector-ca.pem", "root:osbc"},
	{"certificate", "-syslog-cert", "/etc/osbc-api/audit-collector.crt", "root:osbc"},
	{"key", "-syslog-key", "/etc/osbc-api/audit-collector.key", "osbc:osbc"},
}

var syslogRe = regexp.MustCompile(` -syslog-(addr|ca|cert|key|server-name) \S+`)

// withoutCollector is the settings of the web interface with no collector in them.
func (j *job) withoutCollector() (s string, old []byte, err error) {
	if old, err = j.readFile(apiConf, 64<<10); err != nil {
		return "", nil, errors.New("this SBC is not set up yet: use setup")
	}
	s = strings.TrimRight(syslogRe.ReplaceAllString(string(old), ""), "\n")
	if strings.Contains(s, "\n") || !strings.HasPrefix(s, "OSBC_API_ARGS=") || strings.ContainsAny(s, "\"'\\") {
		return "", nil, errors.New("the settings of the web interface are not the ones the console knows")
	}
	return s, old, nil
}

func collectorSet(ctx context.Context, j *job) error {
	if err := j.unfinished(ctx); err != nil {
		return err
	}
	s, old, err := j.withoutCollector()
	if err != nil {
		return err
	}
	got := map[string][]byte{}
	var files []placed
	s += " -syslog-addr " + net.JoinHostPort(j.args["host"], j.args["port"])
	for _, f := range collectorFiles {
		if j.args[f.arg] == "" {
			continue
		}
		b, err := j.fromUSB(ctx, j.args[f.arg], 1<<20)
		if err != nil {
			return err
		}
		mode := os.FileMode(0o640)
		if f.arg == "key" {
			mode = 0o600
		}
		got[f.arg] = b
		files = append(files, placed{f.file, b, mode, f.owner})
		s += " " + f.option + " " + f.file
	}
	if err := checkCollectorFiles(got["ca"], got["certificate"], got["key"], j.Now()); err != nil {
		return err
	}
	w := journal{Conf: string(old)}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.path)
	}
	if err := j.begin(ctx, &w, paths, j.out); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	undo := func() error { return j.filesBack(w) }
	if err := j.aside(w); err != nil {
		return errors.Join(err, undo(), j.forget(w))
	}
	if err = j.place(files); err != nil {
		err = errors.Join(err, undo())
	} else {
		err = j.useAPIConf(ctx, s+"\n", old, undo)
	}
	if errors.Is(err, errFiles) {
		return err // the journal stays, and the timer tries again
	}
	if err := errors.Join(err, j.forget(w)); err != nil {
		return err
	}
	j.say("The audit log goes to the collector. show logs api says why, when it does not arrive.")
	return nil
}

// checkCollectorFiles says what is wrong with the files of a collector before anything is changed: the web interface does not start with files it cannot use.
func checkCollectorFiles(ca, crt, key []byte, now time.Time) error {
	if ca != nil {
		n := 0
		for rest := ca; ; n++ {
			var p *pem.Block
			if p, rest = pem.Decode(rest); p == nil {
				break
			}
			c, err := x509.ParseCertificate(p.Bytes)
			if p.Type != "CERTIFICATE" || err != nil || !c.IsCA {
				return errors.New("the file of the authority holds something that is not the certificate of an authority: nothing was changed")
			}
		}
		if n == 0 {
			return errors.New("the file of the authority holds no certificate: nothing was changed")
		}
	}
	if crt == nil && key == nil {
		return nil
	}
	p, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return errors.New("the certificate and the key are not a pair that can be used: nothing was changed")
	}
	if p.Leaf != nil && now.After(p.Leaf.NotAfter) {
		return errors.New("the certificate is not valid any more: nothing was changed")
	}
	return nil
}

func collectorOff(ctx context.Context, j *job) error {
	if err := j.unfinished(ctx); err != nil {
		return err
	}
	s, old, err := j.withoutCollector()
	if err != nil {
		return err
	}
	if s+"\n" == string(old) {
		return errors.New("the audit log goes to no collector")
	}
	if err := j.useAPIConf(ctx, s+"\n", old, nil); err != nil {
		return err
	}
	for _, f := range collectorFiles {
		_ = os.Remove(j.path(f.file))
	}
	return nil
}

// ---- the journal to a collector ------------------------------------------------------------------

const (
	shipDir  = "/etc/osbc-logfwd"
	shipConf = shipDir + "/logship.json"
	shipUnit = "osbc-logfwd.service"
)

func logshipShow(_ context.Context, j *job) error {
	b, err := j.readFile(shipConf, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		j.say("The logs are not sent anywhere.")
		return nil
	}
	if err != nil {
		return errors.New("the settings cannot be read")
	}
	_, err = j.out.Write(b) // it names the files of the secrets, never a secret
	return err
}

// logshipInstall puts the settings and the files they name in place. Each file is taken from the top folder of the medium by its last name, and is put only into the folder of the
// service: a document that names any other path gets the file of that name in that folder, or nothing.
func logshipInstall(ctx context.Context, j *job) error {
	doc, err := j.fromUSB(ctx, path.Base(shipConf), 64<<10)
	if err != nil {
		return err
	}
	var c map[string]json.RawMessage
	if err := json.Unmarshal(doc, &c); err != nil || c == nil {
		return errors.New("logship.json is not a JSON document")
	}
	type put struct {
		path string
		b    []byte
	}
	var files []put
	for _, k := range []string{"ca_file", "cert_file", "key_file", "bearer_file"} {
		if c[k] == nil {
			continue
		}
		var named string
		if err := json.Unmarshal(c[k], &named); err != nil {
			return errors.New(k + " is not the name of a file")
		}
		name, err := console.CheckKind("file", path.Base(named))
		if err != nil || name == path.Base(shipConf) {
			return errors.New(k + " is not the name of a file on the medium")
		}
		b, err := j.fromUSB(ctx, name, 1<<20)
		if err != nil {
			return err
		}
		files = append(files, put{path.Join(shipDir, name), b})
		if c[k], err = json.Marshal(path.Join(shipDir, name)); err != nil {
			return err
		}
	}
	if doc, err = json.MarshalIndent(c, "", "  "); err != nil {
		return err
	}
	old, _ := j.readFile(shipConf, 64<<10)
	for _, f := range files {
		if err := j.writeFile(f.path, f.b, 0o600, "osbc-logfwd:osbc-logfwd"); err != nil {
			return err
		}
	}
	if err := j.writeFile(shipConf, append(doc, '\n'), 0o640, "root:osbc-logfwd"); err != nil {
		return err
	}
	var said bytes.Buffer
	if err := j.Run(ctx, Proc{Prog: "osbc-logfwd", Args: []string{"check"}, User: "osbc-logfwd", Out: &said, Limit: time.Minute}); err != nil {
		if old == nil {
			_ = os.Remove(j.path(shipConf))
		} else {
			_ = j.writeFile(shipConf, old, 0o640, "root:osbc-logfwd")
		}
		return errors.New("the settings are refused, and the earlier ones stay: " + console.CleanLine(said.String(), 300))
	}
	if err := j.run(ctx, "systemctl", "restart", shipUnit); err != nil {
		return errors.New("the service did not start: see show logs logfwd")
	}
	j.say("The logs are sent. show logs logfwd says why, when they do not arrive.")
	return nil
}

func logshipOff(ctx context.Context, j *job) error {
	if !j.exists(shipConf) {
		return errors.New("the logs are not sent anywhere")
	}
	if err := j.run(ctx, "systemctl", "stop", shipUnit); err != nil {
		return err
	}
	d, err := os.ReadDir(j.path(shipDir))
	if err != nil {
		return err
	}
	for _, f := range d {
		if f.Type().IsRegular() {
			if err := os.Remove(j.path(path.Join(shipDir, f.Name()))); err != nil {
				return err
			}
		}
	}
	j.say("The logs are not sent any more. Take the token back at the collector too.")
	return nil
}
