// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/installer"
)

// The configuration belongs to the management service: osbc-api config does the work as that user, with the store, the checks and the audit records of the service, while the
// service itself is stopped for as long as it takes. A commit goes through the same root helper as one of the web interface.
const commitLimit = 40 * time.Minute

func configRead(what string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error {
		return j.asService(ctx, "", time.Minute, "osbc-api", "config", what)
	}
}

func (j *job) configChange(ctx context.Context, stdin string, args ...string) error {
	return j.withoutAPI(ctx, func() error {
		return j.asService(ctx, stdin, commitLimit, "osbc-api", append([]string{"config"}, args...)...)
	})
}

func configExportUSB(ctx context.Context, j *job) error {
	var b bytes.Buffer
	if err := j.Run(ctx, Proc{Prog: "osbc-api", Args: []string{"config", "export"}, Out: &b, User: "osbc", Limit: time.Minute}); err != nil {
		return errors.New(console.CleanLine(b.String(), 500))
	}
	return j.toUSB(ctx, j.fileName("config", ".json"), func(w io.Writer) error { _, err := w.Write(b.Bytes()); return err })
}

func (j *job) importConfig(ctx context.Context, doc string) error {
	args := []string{"import"}
	if j.args["host-settings"] != "" {
		args = append(args, "-host-settings")
	}
	return j.configChange(ctx, doc, args...)
}

func configImportPaste(ctx context.Context, j *job) error { return j.importConfig(ctx, j.paste) }

func configImportUSB(ctx context.Context, j *job) error {
	b, err := j.fromUSB(ctx, j.args["file"], console.MaxPaste)
	if err != nil {
		return err
	}
	return j.importConfig(ctx, string(b))
}

func configRollback(ctx context.Context, j *job) error {
	return j.configChange(ctx, "", "rollback", "-version", j.args["version"])
}

func setAddress(ctx context.Context, j *job) error {
	args := []string{"set-address", "-link", j.args["link"], "-address", j.args["address"]}
	if g := j.args["gateway"]; g != "" {
		args = append(args, "-gateway", g)
	}
	if err := j.configChange(ctx, "", args...); err != nil {
		return err
	}
	addr, _, _ := strings.Cut(j.args["address"], "/")
	return j.changeAPI(ctx, map[string]string{"-listen": addr})
}

func webAddress(ctx context.Context, j *job) error {
	port := j.args["port"]
	if port == "" {
		port = "8443"
	}
	return j.changeAPI(ctx, map[string]string{"-listen": j.args["address"], "port": port})
}

func webAllow(ctx context.Context, j *job) error {
	if err := j.configChange(ctx, "", "web-allow", "-sources", j.args["sources"]); err != nil {
		return err
	}
	return j.changeAPI(ctx, map[string]string{"-allow": j.args["sources"]})
}

const apiConf = "/etc/osbc-api/osbc-api.conf"

var (
	listenRe = regexp.MustCompile(`(^|[ =])-listen (\S+)`)
	allowRe  = regexp.MustCompile(`(^|[ =])-allow (\S+)`)
)

// changeAPI writes the address or the clients of the web interface into its settings, and restarts it. The other settings of the file stay.
func (j *job) changeAPI(ctx context.Context, set map[string]string) error {
	b, err := j.readFile(apiConf, 64<<10)
	if err != nil {
		return errors.New("this SBC is not set up yet: use setup")
	}
	s := string(b)
	swap := func(re *regexp.Regexp, name, value string) error {
		if len(re.FindAllString(s, -1)) != 1 {
			return fmt.Errorf("the settings of the web interface are not the ones the console knows (%s)", name)
		}
		s = re.ReplaceAllString(s, "${1}"+name+" "+value)
		return nil
	}
	if a, ok := set["-listen"]; ok {
		port := set["port"]
		if port == "" {
			port = "8443"
			if m := listenRe.FindStringSubmatch(s); m != nil {
				port = m[2][strings.LastIndexByte(m[2], ':')+1:]
			}
		}
		if strings.Contains(a, ":") {
			a = "[" + a + "]"
		}
		if err := swap(listenRe, "-listen", a+":"+port); err != nil {
			return err
		}
	}
	if a, ok := set["-allow"]; ok {
		if err := swap(allowRe, "-allow", a); err != nil {
			return err
		}
	}
	return j.useAPIConf(ctx, s, b)
}

// useAPIConf writes the settings of the web interface and restarts it. When it does not start, the old ones come back.
func (j *job) useAPIConf(ctx context.Context, s string, b []byte) error {
	if err := j.writeFile(apiConf, []byte(s), 0o640, "root:osbc"); err != nil {
		return err
	}
	if err := j.Run(ctx, Proc{Prog: "systemctl", Args: []string{"restart", "osbc-api.service"}, Out: j.out, Limit: 20 * time.Minute}); err != nil {
		if werr := j.writeFile(apiConf, b, 0o640, "root:osbc"); werr != nil {
			return werr
		}
		_ = j.Run(ctx, Proc{Prog: "systemctl", Args: []string{"restart", "osbc-api.service"}, Out: j.out, Limit: 20 * time.Minute})
		return errors.New("the web interface did not start with this: its settings are the earlier ones again")
	}
	if err := j.writeIssue(s); err != nil {
		return err
	}
	j.say("The web interface is restarted. Check that its certificate names the address: certificate check")
	return nil
}

// writeIssue puts the address of the web interface on the screen above the login. conf is the settings of the web interface.
func (j *job) writeIssue(conf string) error {
	m := listenRe.FindStringSubmatch(conf)
	if m == nil {
		return nil
	}
	text := installer.Issue(m[2], "as of "+j.Now().UTC().Format("2006-01-02"))
	if j.exists(TestMarker) {
		text += "*** OSBC TEST IMAGE: root can log in. It must never carry real calls. ***\n\n"
	}
	return j.writeFile("/etc/issue", []byte(text), 0o644, "")
}

// ---- the certificate of the web interface --------------------------------------------------------

//nolint:gosec // paths, no credentials
const (
	apiCert = "/etc/osbc-api/api.crt"
	apiKey  = "/etc/osbc-api/api.key"
	newCert = "/etc/osbc-api/.new.crt"
	newKey  = "/etc/osbc-api/.new.key"
)

func certShow(_ context.Context, j *job) error {
	b, err := j.readFile(apiCert, 1<<20)
	if err != nil {
		return errors.New("there is no certificate yet")
	}
	if strings.Contains(string(b), "PRIVATE KEY") {
		return errors.New("the file of the certificate holds a private key: it is not shown. Install the certificate again")
	}
	_, err = j.out.Write(b)
	return err
}

func certCheck(ctx context.Context, j *job) error { return j.run(ctx, "osbc-api", "cert", "check") }

func (j *job) certArgs(sub string) []string {
	args := []string{"cert", sub}
	if n := j.args["names"]; n != "" {
		args = append(args, "-name", n)
	}
	return args
}

func certRequest(ctx context.Context, j *job) error {
	if err := j.run(ctx, "osbc-api", j.certArgs("request")...); err != nil {
		return err
	}
	j.say("Give this request to your certificate authority, then use certificate install.")
	return nil
}

func certSelfSigned(ctx context.Context, j *job) error {
	var b bytes.Buffer
	if err := j.Run(ctx, Proc{Prog: "osbc-api", Args: j.certArgs("self-signed"), Out: &b, Limit: time.Minute}); err != nil {
		return errors.New(console.CleanLine(b.String(), 500))
	}
	s := b.String()
	i := strings.Index(s, "-----BEGIN CERTIFICATE-----")
	k := strings.LastIndex(s, "-----END CERTIFICATE-----")
	if i < 0 || k < i {
		return errors.New("no certificate was made")
	}
	return j.useCert(ctx, []byte(s[i:k]+"-----END CERTIFICATE-----\n"), nil)
}

func certPaste(ctx context.Context, j *job) error {
	if strings.Contains(j.paste, "PRIVATE KEY") {
		return errors.New("this holds a private key: never paste one. Its key stays the one of certificate request; a certificate with a key of its own comes from a USB medium")
	}
	return j.useCert(ctx, []byte(j.paste), nil)
}

func certUSB(ctx context.Context, j *job) error {
	crt, err := j.fromUSB(ctx, j.args["certificate"], 1<<20)
	if err != nil {
		return err
	}
	var key []byte
	if k := j.args["key"]; k != "" {
		if key, err = j.fromUSB(ctx, k, 64<<10); err != nil {
			return err
		}
	}
	return j.useCert(ctx, crt, key)
}

// useCert checks the pair beside the one in use, and puts it in place only when the web interface can start with it.
func (j *job) useCert(ctx context.Context, crt, key []byte) error {
	defer func() { _ = os.Remove(j.path(newCert)); _ = os.Remove(j.path(newKey)) }()
	if err := j.writeFile(newCert, crt, 0o644, "osbc:osbc"); err != nil {
		return err
	}
	check := []string{"cert", "check", "-cert", j.path(newCert)}
	if key != nil {
		if err := j.writeFile(newKey, key, 0o600, "osbc:osbc"); err != nil {
			return err
		}
		check = append(check, "-key", j.path(newKey))
	}
	if err := j.run(ctx, "osbc-api", check...); err != nil {
		return errors.New("the certificate was refused: nothing was changed")
	}
	oldCrt, _ := j.readFile(apiCert, 1<<20)
	oldKey, _ := j.readFile(apiKey, 64<<10)
	put := func(c, k []byte) error {
		if k != nil {
			if err := j.writeFile(apiKey, k, 0o600, "osbc:osbc"); err != nil {
				return err
			}
		}
		return j.writeFile(apiCert, c, 0o644, "osbc:osbc")
	}
	if err := put(crt, key); err != nil {
		return err
	}
	restart := Proc{Prog: "systemctl", Args: []string{"restart", "osbc-api.service"}, Out: j.out, Limit: 20 * time.Minute}
	if err := j.Run(ctx, restart); err != nil {
		if oldCrt == nil || oldKey == nil {
			return errors.New("the web interface did not start with this certificate")
		}
		if err := put(oldCrt, oldKey); err != nil {
			return err
		}
		_ = j.Run(ctx, restart)
		return errors.New("the web interface did not start with this certificate: the earlier one is in place again")
	}
	j.say("The web interface uses the certificate.")
	return nil
}
