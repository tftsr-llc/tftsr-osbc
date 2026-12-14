// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func i3ApplyCfg() config.Config {
	c := lostCfg()
	c.LoST, c.Trunks[0].LoSTURIs = nil, nil
	c.I3Logging = &config.I3Logging{ElementID: "sbc1.example.com", AgencyID: "county.example.org", InsecureHTTP: true, SingleServerOK: true,
		Servers: []config.I3LogServer{{URL: "http://192.0.2.10/i3"}}}
	return c
}

// i3Applier is lostApplier with the set-up of the logging service recorded too.
func i3Applier(t *testing.T) (*SystemApplier, *[]string, *error, string) {
	t.Helper()
	a, ran, _, root := lostApplier(t)
	fail := new(error)
	a.I3Setup = func(context.Context) error {
		_, err := os.Stat(filepath.Join(root, "etc/osbc-i3log/osbc.json"))
		*ran = append(*ran, "i3:"+strconv.FormatBool(err == nil))
		e := *fail
		*fail = nil
		return e
	}
	return a, ran, fail, root
}

// The service is set up before the signalling service that copies to it is restarted, restarted alone for a change of what it alone reads, and stopped
// after the restart that ends the copies.
func TestTheLoggingServiceIsSetUpWithItsConfiguration(t *testing.T) {
	a, ran, _, root := i3Applier(t)
	if err := a.Apply(i3ApplyCfg()); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "i3:true", "kamailio")

	c := i3ApplyCfg()
	c.I3Logging.SpoolMaxMB = 100
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "i3:true")

	c.Trunks[0].Host = "203.0.113.77" // nothing the service reads
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "kamailio")

	without := i3ApplyCfg()
	without.I3Logging = nil
	if err := a.Apply(without); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "kamailio", "i3:false")
	if _, err := os.Stat(filepath.Join(root, "etc/osbc-i3log/osbc.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("its configuration is left: %v", err)
	}
}

func TestAFailedLoggingServiceSetUpPutsThePreviousConfigurationBack(t *testing.T) {
	a, ran, fail, root := i3Applier(t)
	*fail = errors.New("the key cannot be read")
	if err := a.Apply(i3ApplyCfg()); err == nil {
		t.Fatal("applied")
	}
	wantRan(t, ran, "i3:true", "i3:false")
	if _, err := os.Stat(filepath.Join(root, "etc/kamailio/kamailio.cfg")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("kamailio.cfg is left: %v", err)
	}
}

func TestTheLoggingServiceGetsCopiesOfItsTLSAndSigningFiles(t *testing.T) {
	a, _, _, root := i3Applier(t)
	c := i3ApplyCfg()
	c.TLSContexts = []config.TLSContext{{Name: "logs", CAFile: "/etc/osbc/tls/county.pem", CertificateFile: "/etc/osbc/tls/me.crt", PrivateKeyFile: "/etc/osbc/tls/me.key"}}
	c.I3Logging.TLSContext, c.I3Logging.InsecureHTTP = "logs", false
	c.I3Logging.Servers = []config.I3LogServer{{URL: "https://log1.example.com/i3"}}
	c.I3Logging.Signing = config.I3Signing{Key: "/etc/osbc/tls/sig.key", Cert: "/etc/osbc/tls/sig.pem"}
	if err := a.Apply(c); err == nil {
		t.Error("applied without the files")
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/osbc/tls"), 0o750); err != nil {
		t.Fatal(err)
	}
	names := map[string]string{render.I3CAFile: "county.pem", render.I3CertificateFile: "me.crt", render.I3PrivateKeyFile: "me.key",
		render.I3SigningKeyFile: "sig.key", render.I3SigningCertFile: "sig.pem"}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(root, "etc/osbc/tls", n), []byte("the "+n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	for name, src := range names {
		p := filepath.Join(root, "etc/osbc-i3log", name)
		b, err := os.ReadFile(p) //nolint:gosec // a test
		if err != nil || string(b) != "the "+src {
			t.Errorf("%s: %q %v", name, b, err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
}
