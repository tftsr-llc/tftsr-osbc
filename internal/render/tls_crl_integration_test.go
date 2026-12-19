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
	s, _ := crlRigWith(t, kept, revoked, next)
	return s
}

// crlRigWith also returns what the profile is for a kept or not kept list, as the host renders it.
func crlRigWith(t *testing.T, kept, revoked bool, next time.Duration) (*sbc, func(bool) string) {
	t.Helper()
	var c config.Config
	cfg := func(cc *config.Config) {
		trunkConfig("pbx.test")(cc)
		cc.TLSContexts[1].CRLURLs = []string{"http://crl.example.net/root.crl"}
		c = *cc
	}
	profile := func(k bool) string {
		files, err := KamailioWith(c, license.Free(), Runtime{CRLKept: map[string]bool{"carrier": k}})
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(strings.ReplaceAll(files["tls.cfg"], "/etc/osbc/tls/", "/work/tls/"), CRLDir, "/work/crl")
	}
	post := func(f Files) { f["tls.cfg"] = profile(kept) }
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
	return startSBCPrepared(t, cfg, post, prep), profile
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

// A running service reads the profile again on a reload (what the host does when a list arrives or ends, instead of a restart that drops every call): a list
// that is named is then enforced, and one that is dropped is not; a profile it cannot read is reported by the exit status.
func TestAReloadOfTheTLSProfileTakesAListIntoUseAndOutOfUse(t *testing.T) {
	s, profile := crlRigWith(t, false, true, 24*time.Hour)
	if got := s.probe("tls-trunk"); !strings.Contains(got, "invite=true") {
		t.Fatalf("with no list named the revoked certificate was refused: %q", got)
	}
	write := func(text string) {
		if err := os.WriteFile(filepath.Join(s.dir, "tls.cfg"), []byte(text), 0o644); err != nil { //nolint:gosec // a fixture read by a container
			t.Fatal(err)
		}
	}
	write(profile(true))
	out, err := s.exec("kamcmd", "tls.reload")
	if err != nil {
		t.Fatalf("tls.reload: %v\n%s", err, out)
	}
	t.Logf("a good profile: %q", out)
	// (a connection that is up keeps the context it was made with: a revoked peer that is connected is not dropped by a reload, which docs/ALARMS.md says)
	if got := s.probe("tls-trunk"); strings.Contains(got, "invite=true") {
		t.Errorf("a list that is named and was read by a reload was not enforced: %q", got)
	}
	var got string
	write(profile(false))
	if out, err := s.exec("kamcmd", "tls.reload"); err != nil {
		t.Fatalf("tls.reload: %v\n%s", err, out)
	}
	// (the gate on a trunk that failed its handshake is lifted by the next probe of the trunk: a call is tried until that has had its time)
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(3 * time.Second) {
		if got = s.probe("tls-trunk"); strings.Contains(got, "invite=true") {
			break
		}
	}
	if !strings.Contains(got, "invite=true") {
		t.Errorf("after the list was dropped and the profile read again the trunk was still refused: %q", got)
	}
	write("this is not a profile\n")
	out, err = s.exec("sh", "-c", "kamcmd tls.reload; echo exit=$?")
	t.Logf("a broken profile: err=%v out=%q", err, out)
	// kamcmd exits 0 on a fault: the reply says it (osbc-crl reload reads it)
	if !strings.Contains(out, "error: 500") {
		t.Errorf("a profile that cannot be read was not reported in the reply: %q", out)
	}
}

// listenerCRLRig starts the SBC with a TLS listener that requires a client certificate and has revocation lists, kept or not, and a list of the root that revokes
// the certificate of the probe's valid client (or not).
func listenerCRLRig(t *testing.T, kept, revoked bool) *sbc {
	t.Helper()
	var c config.Config
	cfg := func(cc *config.Config) {
		listenerConfig("required")(cc)
		cc.TLSContexts[0].CRLURLs = []string{"http://crl.example.net/root.crl"}
		c = *cc
	}
	post := func(f Files) {
		files, err := KamailioWith(c, license.Free(), Runtime{CRLKept: map[string]bool{"server": kept}})
		if err != nil {
			t.Fatal(err)
		}
		f["tls.cfg"] = strings.ReplaceAll(strings.ReplaceAll(files["tls.cfg"], "/etc/osbc/tls/", "/work/tls/"), CRLDir, "/work/crl")
	}
	prep := func(dir, ip string) {
		root := writeTestPKI(t, dir, ip)
		b, err := os.ReadFile(filepath.Join(dir, "tls", "client.crt")) //nolint:gosec // a fixture of this test
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(b)
		leaf, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(24 * time.Hour)}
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
		writeFixture(t, filepath.Join(dir, "crl", "server.pem"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	}
	return startSBCPrepared(t, cfg, post, prep)
}

// The TLS listener looks a client's certificate up in the kept list: a revoked one is refused, another is let in, and with no list kept the context is not checked.
func TestARevokedClientCertificateIsRefusedByTheTLSListenerWhileAGoodListIsKept(t *testing.T) {
	got := listenerCRLRig(t, true, true).probe("tls-listener")
	for _, want := range []string{"valid=refused", "nocert=refused", "rogue=refused"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

func TestAClientCertificateThatIsNotRevokedIsLetInByTheTLSListenerWhileAGoodListIsKept(t *testing.T) {
	if got := listenerCRLRig(t, true, false).probe("tls-listener"); !strings.Contains(got, "valid=accepted") {
		t.Errorf("a good list that does not name the client refused it: %q", got)
	}
}

func TestWithNoListKeptTheTLSListenerDoesNotCheckAClientCertificate(t *testing.T) {
	if got := listenerCRLRig(t, false, true).probe("tls-listener"); !strings.Contains(got, "valid=accepted") {
		t.Errorf("a listener with no list kept checked the client: %q", got)
	}
}
