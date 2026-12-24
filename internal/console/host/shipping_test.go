// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (m *machine) stick(t *testing.T, files map[string]string) {
	t.Helper()
	m.plug(stick)
	if err := os.MkdirAll(m.path(mediumDir), 0o700); err != nil {
		t.Fatal(err)
	}
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(m.path(mediumDir), n), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// testPair is an authority, and a certificate of it with its key.
func testPair(t *testing.T) (ca, crt, key string) {
	t.Helper()
	cak, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	from, to := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: from, NotAfter: to, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	a, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &cak.PublicKey, cak)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "sbc"}, NotBefore: from, NotAfter: to}, tmpl, &k.PublicKey, cak)
	if err != nil {
		t.Fatal(err)
	}
	d, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(typ string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})) }
	return enc("CERTIFICATE", a), enc("CERTIFICATE", l), enc("PRIVATE KEY", d)
}

func TestTheAuditLogGoesToACollector(t *testing.T) {
	m := newMachine(t)
	ca, crt, key := testPair(t)
	m.stick(t, map[string]string{"ca.pem": ca, "c.crt": crt, "c.key": key})
	const base = "OSBC_API_ARGS=-listen 10.0.0.5:8443 -cert /etc/osbc-api/api.crt -key /etc/osbc-api/api.key -allow 10.0.0.0/24"
	m.put(t, apiConf, base+" -syslog-addr old.example:6514 -syslog-server-name x\n")
	if out, code := m.line(t, "audit collector set logs.example.org 6514 ca ca.pem certificate c.crt key c.key confirm"); code != 0 {
		t.Fatal(out)
	}
	want := base + " -syslog-addr logs.example.org:6514 -syslog-ca /etc/osbc-api/audit-collector-ca.pem -syslog-cert /etc/osbc-api/audit-collector.crt -syslog-key /etc/osbc-api/audit-collector.key\n"
	if s := m.get(t, apiConf); s != want {
		t.Fatalf("%q", s)
	}
	if m.get(t, "/etc/osbc-api/audit-collector.key") != key {
		t.Error("the key is not there")
	}
	for _, bad := range []string{"a 6514 certificate c.crt", "-x 6514", "a;b 6514", "a 0", "a 6514 ca ../../etc/shadow", "a 6514 ca -rf"} {
		if _, code := m.line(t, "audit collector set "+bad+" confirm"); code == 0 || m.get(t, apiConf) != want {
			t.Errorf("taken: %s", bad)
		}
	}
	// a file that cannot be used is seen before anything is changed, and settings with which the web interface does not run go back with their files
	_, _, other := testPair(t)
	m.stick(t, map[string]string{"text.pem": "no certificate", "leaf.pem": crt, "other.key": other, "ca2.pem": ca + ca})
	for _, bad := range []string{"ca text.pem", "ca leaf.pem", "certificate c.crt key other.key", "certificate text.pem key c.key"} {
		if _, code := m.line(t, "audit collector set b.example 6514 "+bad+" confirm"); code != exitFailed || m.get(t, apiConf) != want || m.get(t, "/etc/osbc-api/audit-collector-ca.pem") != ca {
			t.Errorf("taken: %s", bad)
		}
	}
	m.api = func(string) error {
		if m.get(t, apiConf) != want {
			return errors.New("no answer")
		}
		return nil
	}
	if _, code := m.line(t, "audit collector set b.example 6514 ca ca2.pem confirm"); code != exitFailed || m.get(t, apiConf) != want || m.get(t, "/etc/osbc-api/audit-collector-ca.pem") != ca {
		t.Error("settings the web interface does not run with stay")
	}
	if l, _ := filepath.Glob(filepath.Join(m.path("/etc/osbc-api"), ".*")); len(l) != 0 {
		t.Error("files are left:", l)
	}
	m.api = nil
	if out, code := m.line(t, "audit collector off confirm"); code != 0 || m.get(t, apiConf) != base+"\n" || m.exists("/etc/osbc-api/audit-collector.key") {
		t.Fatal(out, m.get(t, apiConf))
	}
	if _, code := m.line(t, "audit collector off confirm"); code == 0 {
		t.Error("there was no collector any more")
	}
}

func TestTheLogsGoToACollector(t *testing.T) {
	m := newMachine(t)
	m.put(t, shipDir+"/.keep", "")
	if out, code := m.line(t, "logship show"); code != 0 || !strings.Contains(out, "not sent") {
		t.Fatal(out)
	}
	// whatever folder the document names, only the folder of the service is written and only the medium is read
	m.stick(t, map[string]string{"logship.json": `{"url":"https://c.example:4318","ca_file":"/etc/osbc-logfwd/ca.pem","bearer_file":"/etc/shadow"}`, "ca.pem": "CA"})
	m.put(t, "/etc/shadow", "SECRET")
	if out, code := m.line(t, "logship install usb confirm"); code == 0 || m.exists(shipConf) || strings.Contains(out, "SECRET") {
		t.Fatal("a file that is not on the medium was taken", out)
	}
	m.stick(t, map[string]string{"shadow": "TOKEN"})
	if out, code := m.line(t, "logship install usb confirm"); code != 0 {
		t.Fatal(out)
	}
	if m.get(t, "/etc/shadow") != "SECRET" || m.get(t, shipDir+"/shadow") != "TOKEN" || !strings.Contains(m.get(t, shipConf), `"/etc/osbc-logfwd/shadow"`) {
		t.Fatal(m.get(t, shipConf))
	}
	if p := m.ran("osbc-logfwd"); len(p) != 1 || p[0].User != "osbc-logfwd" {
		t.Fatalf("%+v", p)
	}
	if out, _ := m.line(t, "logship show"); strings.Contains(out, "TOKEN") || !strings.Contains(out, "c.example") {
		t.Fatal(out)
	}
	before := m.get(t, shipConf)
	for name, doc := range map[string]string{"no document": "x", "null": "null", "a number": `{"ca_file":1}`, "a dot": `{"ca_file":".."}`, "itself": `{"ca_file":"logship.json"}`, "an option": `{"ca_file":"-rf"}`} {
		m.stick(t, map[string]string{"logship.json": doc})
		if _, code := m.line(t, "logship install usb confirm"); code == 0 || m.get(t, shipConf) != before {
			t.Errorf("%s was taken", name)
		}
	}
	say := m.say
	m.stick(t, map[string]string{"logship.json": `{"nothing":1}`})
	m.say = func(p Proc) (string, error) {
		if p.Prog == "osbc-logfwd" {
			return "unknown key", errExit
		}
		if p.Prog == "lsblk" {
			return lsblkOf(stick), nil
		}
		return "", nil
	}
	if out, code := m.line(t, "logship install usb confirm"); code == 0 || m.get(t, shipConf) != before || !strings.Contains(out, "unknown key") {
		t.Fatal("refused settings stay", out)
	}
	m.say = say
	if out, code := m.line(t, "logship off confirm"); code != 0 || m.exists(shipConf) || m.exists(shipDir+"/shadow") {
		t.Fatal(out)
	}
}
