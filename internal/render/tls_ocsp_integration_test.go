// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ocsp"
)

// ocspRig starts the SBC with a TLS trunk whose context pins the trunk's certificate for OCSP, and returns the table key of that certificate as the installer
// writes it (the context and the serial in decimal): the test then proves that what Go writes is what the signalling service's own variable reads.
func ocspRig(t *testing.T) (*sbc, string) {
	t.Helper()
	var serial string
	cfg := func(c *config.Config) {
		trunkConfig("pbx.test")(c)
		c.TLSContexts[1].OCSPURL = "http://ocsp.example.net/"
		c.TLSContexts[1].OCSPCertFiles = []string{"/etc/osbc/tls/trunk.crt"}
	}
	prep := func(dir, ip string) {
		writeTestPKI(t, dir, ip)
		b, err := os.ReadFile(filepath.Join(dir, "tls", "trunk.crt")) //nolint:gosec // a fixture of this test
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(b)
		leaf, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		serial = leaf.SerialNumber.String()
	}
	s := startSBCPrepared(t, cfg, nil, prep)
	return s, "carrier|" + serial
}

// A certificate the table names is refused by the trunk's certificate gate: the probe and the call both fail, and the key the installer writes is the one the
// signalling service reads from the connection.
func TestARevokedTrunkCertificateInTheTableIsRefused(t *testing.T) {
	s, key := ocspRig(t)
	if got := s.probe("tls-trunk"); !strings.Contains(got, "invite=true") {
		t.Fatalf("with an empty table the trunk was refused: %q", got)
	}
	if err := ocsp.Reconcile(s.rpc, map[string]string{key: "revoked"}); err != nil {
		t.Fatal(err)
	}
	var got string
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(3 * time.Second) {
		if got = s.probe("tls-trunk"); !strings.Contains(got, "invite=true") {
			break
		}
	}
	if strings.Contains(got, "invite=true") {
		t.Fatalf("a call went to a trunk whose certificate the table refuses (key %s): %q", key, got)
	}
	// the entry is taken out: the trunk is called again once a probe has passed
	if err := ocsp.Reconcile(s.rpc, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(3 * time.Second) {
		if got = s.probe("tls-trunk"); strings.Contains(got, "invite=true") {
			break
		}
	}
	if !strings.Contains(got, "invite=true") {
		t.Errorf("after the entry was removed the trunk was still refused: %q", got)
	}
}

// An entry for another certificate refuses nothing.
func TestAnEntryForAnotherCertificateRefusesNothing(t *testing.T) {
	s, _ := ocspRig(t)
	if err := ocsp.Reconcile(s.rpc, map[string]string{"carrier|deadbeef": "revoked", "other|1": "revoked"}); err != nil {
		t.Fatal(err)
	}
	if got := s.probe("tls-trunk"); !strings.Contains(got, "invite=true") {
		t.Errorf("an entry for another certificate refused the trunk: %q", got)
	}
}

// A key in hex (what the table once held) refuses nothing: the signalling service reads the serial as a decimal number.
func TestAHexKeyRefusesNothing(t *testing.T) {
	s, key := ocspRig(t)
	n, _ := new(big.Int).SetString(strings.TrimPrefix(key, "carrier|"), 10)
	hex := "carrier|" + n.Text(16)
	if hex == key {
		t.Skip("the serial reads the same in both")
	}
	if err := ocsp.Reconcile(s.rpc, map[string]string{hex: "revoked"}); err != nil {
		t.Fatal(err)
	}
	if got := s.probe("tls-trunk"); !strings.Contains(got, "invite=true") {
		t.Errorf("a hex key refused the trunk: %q", got)
	}
}
