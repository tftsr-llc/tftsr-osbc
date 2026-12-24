// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
)

// The configuration belongs to the management service: osbc-api config does the work as that user, with the store, the checks and the audit records of the service, while the
// service itself is stopped for as long as it takes. A commit goes through the same root helper as one of the web interface.
const commitLimit = 40 * time.Minute

func configRead(what string) func(context.Context, *job) error {
	return func(ctx context.Context, j *job) error {
		return j.asService(ctx, "", time.Minute, "osbc-api", "config", what)
	}
}

func configExportUSB(ctx context.Context, j *job) error {
	var b bytes.Buffer
	if err := j.Run(ctx, Proc{Prog: "osbc-api", Args: []string{"config", "export"}, Out: &b, User: "osbc", Limit: time.Minute}); err != nil {
		return errors.New(console.CleanLine(b.String(), 500))
	}
	return j.toUSB(ctx, j.fileName("config", ".json"), func(w io.Writer) error { _, err := w.Write(b.Bytes()); return err })
}

func (j *job) importArgs() []string {
	if j.args["host-settings"] != "" {
		return []string{"import", "-host-settings"}
	}
	return []string{"import"}
}

func configImportPaste(ctx context.Context, j *job) error {
	return j.configChange(ctx, change{stdin: j.paste, args: j.importArgs()})
}

func configImportUSB(ctx context.Context, j *job) error {
	b, err := j.fromUSB(ctx, j.args["file"], console.MaxPaste)
	if err != nil {
		return err
	}
	return j.configChange(ctx, change{stdin: string(b), args: j.importArgs()})
}

func configRollback(ctx context.Context, j *job) error {
	if j.left != nil && strconv.Itoa(j.left.Version) == j.args["version"] { // it was tried just now, with the files that belong to it
		return fmt.Errorf("the configuration does not go back to version %d: what was said before this is why", j.left.Version)
	}
	return j.configChange(ctx, change{args: []string{"rollback", "-version", j.args["version"]}})
}

func setAddress(ctx context.Context, j *job) error {
	args := []string{"set-address", "-link", j.args["link"], "-address", j.args["address"]}
	if g := j.args["gateway"]; g != "" {
		args = append(args, "-gateway", g)
	}
	addr, _, _ := strings.Cut(j.args["address"], "/")
	if err := j.configChange(ctx, change{args: args, web: addr}); err != nil {
		return err
	}
	j.say("Check that the certificate of the web interface names the address: certificate check")
	return nil
}

func webAddress(ctx context.Context, j *job) error {
	port := j.args["port"]
	if port == "" {
		st, err := j.confState(ctx)
		if err != nil {
			return err
		}
		port = strconv.Itoa(st.Port)
	}
	if err := j.configChange(ctx, change{args: []string{"set-web", "-address", j.args["address"], "-port", port}, web: j.args["address"]}); err != nil {
		return err
	}
	j.say("Check that the certificate of the web interface names the address: certificate check")
	return nil
}

func webAllow(ctx context.Context, j *job) error {
	if a, err := netip.ParseAddr(j.source); err == nil && j.args["without-me"] == "" {
		in := func(s string) bool {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				o, err := netip.ParseAddr(s)
				return err == nil && o == a
			}
			return p.Contains(a)
		}
		if !slices.ContainsFunc(strings.Split(j.args["sources"], ","), in) {
			return fmt.Errorf("this would lock you out: you come from %s, and no network of the list has it. Add it, or say without-me at the end", a)
		}
	}
	return j.configChange(ctx, change{args: []string{"web-allow", "-sources", j.args["sources"]}})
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
	conf, err := j.readFile(apiConf, 64<<10)
	if err != nil {
		return errors.New("this SBC is not set up yet: use setup")
	}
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
	files := []placed{{apiCert, crt, 0o644, "osbc:osbc"}}
	if key != nil {
		files = append(files, placed{apiKey, key, 0o600, "osbc:osbc"})
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.path)
	}
	w := journal{Conf: string(conf)}
	if err := j.begin(ctx, &w, paths, j.out); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	if err = j.aside(w); err == nil {
		err = j.place(files)
	}
	if err == nil {
		err = j.startAPI(ctx, "restart", string(conf), j.out)
	}
	if err != nil {
		_ = j.stopAPI(ctx, j.out)
		c, _, berr := j.takeBack(ctx, w)
		_ = j.startAPI(ctx, "start", c, j.out)
		return errors.Join(fmt.Errorf("the web interface did not start with this certificate (%w): the earlier one is in place again", err), berr)
	}
	if err := j.forget(); err != nil {
		return err
	}
	j.say("The web interface uses the certificate.")
	return nil
}
