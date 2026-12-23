// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An upgrade restarts the signalling service, and so does its way back: with a pair the service does not start on, neither brings the calls back.
func TestAnUpgradeDoesNotQuiesceANodeWhosePairDoesNotMatch(t *testing.T) {
	pair := func() (cert, key []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		kd, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	}
	cert, key := pair()
	_, other := pair()
	const profile = "[server:any]\ncertificate = /etc/osbc/tls/s.crt\nprivate_key = /etc/osbc/tls/s.key\n"
	for name, c := range map[string]struct {
		files  map[string][]byte
		want   string // of the refusal
		judged string // of the audit line
	}{
		"no TLS":              {nil, "", ""},
		"a pair":              {map[string][]byte{"tls.cfg": []byte(profile), "s.crt": cert, "s.key": key}, "", ""},
		"the key of another":  {map[string][]byte{"tls.cfg": []byte(profile), "s.crt": cert, "s.key": other}, "does not belong", ""},
		"a key that is gone":  {map[string][]byte{"tls.cfg": []byte(profile), "s.crt": cert}, "s.key is missing", ""},
		"a key not judged":    {map[string][]byte{"tls.cfg": []byte(profile), "s.crt": cert, "s.key": []byte("-----BEGIN ODD-----\n")}, "", "tls-pair-not-judged"},
		"an empty key":        {map[string][]byte{"tls.cfg": []byte(profile), "s.crt": cert, "s.key": {}}, "holds no certificate or key", ""},
		"a profile not there": {map[string][]byte{"s.crt": cert, "s.key": other}, "", ""},
	} {
		r := newEnvRig(t)
		for n, b := range c.files {
			d := "etc/osbc/tls"
			if n == "tls.cfg" {
				d = "etc/kamailio"
			}
			if err := os.MkdirAll(filepath.Join(r.root, d), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(r.root, d, n), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		env := r.env(false)
		err := tlsPairs(r.options(false), env.Audit)
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if out := r.out.String(); c.judged == "" && out != "" || !strings.Contains(out, c.judged) {
			t.Errorf("%s: %q", name, out)
		}
		if c.want != "" { // and it is asked before the node is
			if err := env.Quiesce(); err == nil || !strings.Contains(err.Error(), c.want) || len(r.log) != 0 {
				t.Errorf("%s: %v, commands %v", name, err, r.log)
			}
		}
	}
}
