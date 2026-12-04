// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// crlRig starts the SBC with a TLS trunk whose context has revocation lists, kept or not, and a list of the root that revokes the trunk's certificate (or not).
// kept says whether the profile names the list (what the host decides when it renders); next is when the list ends, and revoked whether it names the trunk.
func crlRig(t *testing.T, kept, revoked bool, next time.Duration) *sbc {
	t.Helper()
	var c config.Config
	cfg := func(cc *config.Config) {
		trunkConfig("pbx.test")(cc)
		cc.TLSContexts[1].CRLURLs = []string{"http://crl.example.net/root.crl"}
		c = *cc
	}
	post := func(f Files) {
		files, err := KamailioWith(c, license.Free(), Runtime{CRLKept: map[string]bool{"carrier": kept}})
		if err != nil {
			t.Fatal(err)
		}
		f["tls.cfg"] = strings.ReplaceAll(strings.ReplaceAll(files["tls.cfg"], "/etc/osbc/tls/", "/work/tls/"), CRLDir, "/work/crl")
	}
	prep := func(dir, ip string) {
		root := writeTestPKI(t, dir, ip)
		b, err := os.ReadFile(filepath.Join(dir, "tls", "trunk.crt")) //nolint:gosec // a fixture of this test
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(b)
		leaf, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(next)}
		if revoked {
			tpl.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: time.Now().Add(-30 * time.Minute)}}
		}
		der, err := x509.CreateRevocationList(rand.Reader, tpl, root.cert, root.key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "crl"), 0o755); err != nil { //nolint:gosec // a fixture directory read by a container
			t.Fatal(err)
		}
		writeFixture(t, filepath.Join(dir, "crl", "carrier.pem"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	}
	return startSBCPrepared(t, cfg, post, prep)
}

// With a good list kept the trunk's certificate is looked up in it: a trunk whose certificate is revoked is not called, one that is not revoked is.
func TestARevokedTLSTrunkCertificateIsRefusedWhileAGoodListIsKept(t *testing.T) {
	got := crlRig(t, true, true, 24*time.Hour).probe("tls-trunk")
	if strings.Contains(got, "invite=true") || !strings.Contains(got, "caller=SIP/2.0_503") {
		t.Errorf("a call went to a trunk whose certificate is revoked, or the caller was not refused: %q", got)
	}
}

func TestATLSTrunkWhoseCertificateIsNotRevokedIsCalledWhileAGoodListIsKept(t *testing.T) {
	got := crlRig(t, true, false, 24*time.Hour).probe("tls-trunk")
	if !strings.Contains(got, "invite=true") {
		t.Errorf("a good list that does not name the trunk refused it: %q", got)
	}
}

// With no list kept the context is not checked (the owner's rule: fail open, with an alarm): the same revoked certificate is accepted.
func TestWithNoListKeptTheContextIsNotCheckedAndARevokedCertificateIsAccepted(t *testing.T) {
	got := crlRig(t, false, true, 24*time.Hour).probe("tls-trunk")
	if !strings.Contains(got, "invite=true") {
		t.Errorf("a context with no list kept was checked: %q", got)
	}
}

// What the signalling service has loaded stays: a list that ends refuses every peer of the context until the profile is rendered again without it (docs).
func TestAListThatHasEndedRefusesTheContextsPeersUntilTheProfileIsRenderedAgain(t *testing.T) {
	got := crlRig(t, true, false, -time.Minute).probe("tls-trunk")
	if strings.Contains(got, "invite=true") {
		t.Errorf("an ended list was not enforced (the docs and the timer's design assume it is): %q", got)
	}
}
