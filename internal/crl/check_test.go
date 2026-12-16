// SPDX-License-Identifier: AGPL-3.0-only

package crl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func (a ca) issue(t *testing.T, serial int64, isCA bool, cn string) ca {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(24 * time.Hour), IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca{c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func keep(t *testing.T, path string, ders ...[]byte) {
	t.Helper()
	var b []byte
	for _, d := range ders {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: d})...)
	}
	// the way the lists are written: a new file renamed over the old one
	if err := WriteFile(filepath.Dir(path), filepath.Base(path), b); err != nil {
		t.Fatal(err)
	}
}

func TestTheKeptListSaysWhichCertificatesAreRevoked(t *testing.T) {
	root := newCA(t, "peer CA")
	leaf, other := root.issue(t, 7, false, "a"), root.issue(t, 8, false, "b")
	path := filepath.Join(t.TempDir(), "psap.pem")
	k := NewListFile(path)
	chain := []*x509.Certificate{leaf.cert, root.cert}
	if k.Revoked(chain, t0) {
		t.Fatal("revoked with no list")
	}
	keep(t, path, root.list(t, 1, t0.Add(-time.Hour), t0.Add(time.Hour), 7))
	if !k.Revoked(chain, t0) {
		t.Fatal("a listed certificate is taken")
	}
	if k.Revoked([]*x509.Certificate{other.cert, root.cert}, t0) {
		t.Fatal("an unlisted certificate is refused")
	}
	// a new list is read without a restart
	keep(t, path, root.list(t, 2, t0.Add(-time.Minute), t0.Add(time.Hour), 8))
	if k.Revoked(chain, t0) || !k.Revoked([]*x509.Certificate{other.cert, root.cert}, t0) {
		t.Fatal("the new list was not read")
	}
}

func TestAListThatIsNotTheIssuersOrNotCurrentSaysNothing(t *testing.T) {
	root, evil := newCA(t, "peer CA"), newCA(t, "peer CA")
	leaf := root.issue(t, 7, false, "a")
	chain := []*x509.Certificate{leaf.cert, root.cert}
	for name, der := range map[string][]byte{
		"another authority's": evil.list(t, 1, t0.Add(-time.Hour), t0.Add(time.Hour), 7),
		"ended":               root.list(t, 1, t0.Add(-2*time.Hour), t0.Add(-time.Hour), 7),
		"not valid yet":       root.list(t, 1, t0.Add(time.Hour), t0.Add(2*time.Hour), 7),
	} {
		path := filepath.Join(t.TempDir(), "psap.pem")
		keep(t, path, der)
		if NewListFile(path).Revoked(chain, t0) {
			t.Errorf("%s list was believed", name)
		}
	}
	path := filepath.Join(t.TempDir(), "psap.pem")
	if err := os.WriteFile(path, []byte("not a list"), 0o600); err != nil {
		t.Fatal(err)
	}
	if NewListFile(path).Revoked(chain, t0) {
		t.Error("a damaged file was believed")
	}
}

func TestARevokedIntermediateRevokesWhatItSigned(t *testing.T) {
	root := newCA(t, "peer CA")
	inter := root.issue(t, 5, true, "intermediate")
	leaf := inter.issue(t, 7, false, "a")
	path := filepath.Join(t.TempDir(), "psap.pem")
	keep(t, path, root.list(t, 1, t0.Add(-time.Hour), t0.Add(time.Hour), 5), inter.list(t, 1, t0.Add(-time.Hour), t0.Add(time.Hour)))
	if !NewListFile(path).Revoked([]*x509.Certificate{leaf.cert, inter.cert, root.cert}, t0) {
		t.Error("a certificate of a revoked intermediate is taken")
	}
}

// A context whose lists are read as they are kept (the MSRP relay) is named by no profile: it is neither what is to be rendered nor what was.
func TestAListReadAsItIsKeptIsNoReasonToRenderAgain(t *testing.T) {
	a := newCA(t, "peer CA")
	dir, caFile := setup(t, a)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	keep(t, filepath.Join(dir, "sip.pem"), a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	keep(t, filepath.Join(dir, "text.pem"), a.list(t, 1, t0.Add(-time.Hour), t0.Add(24*time.Hour)))
	st := Installed(dir, []Source{{Context: "sip", URLs: []string{"http://x/a"}, CAFile: caFile}, {Context: "text", URLs: []string{"http://x/b"}, CAFile: caFile, Live: true}}, nil, t0)
	if len(st.Kept) != 1 || st.Kept[0] != "sip" || len(st.Entries) != 2 || st.Entries[0].Live || !st.Entries[1].Live {
		t.Errorf("%+v", st)
	}
}

// A file that cannot be read as lists is not read again at every handshake, is said once, and what was read before stays in force.
func TestAFileThatCannotBeReadIsSaidOnceAndTheLastListsStay(t *testing.T) {
	root := newCA(t, "peer CA")
	leaf := root.issue(t, 7, false, "a")
	chain := []*x509.Certificate{leaf.cert, root.cert}
	path := filepath.Join(t.TempDir(), "psap.pem")
	var said []string
	k := NewListFile(path)
	k.Logf = func(format string, args ...any) { said = append(said, fmt.Sprintf(format, args...)) }
	if k.Revoked(chain, t0) || len(said) != 0 {
		t.Fatal("a list that is not there yet is nothing to report", said)
	}
	keep(t, path, root.list(t, 1, t0.Add(-time.Hour), t0.Add(time.Hour), 7))
	if !k.Revoked(chain, t0) {
		t.Fatal("not read")
	}
	if len(k.lists) != 1 || k.lists[0].rl.RevokedCertificateEntries != nil {
		t.Error("the parsed entries are held beside the serial numbers")
	}
	if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if !k.Revoked(chain, t0) {
			t.Fatal("the lists read before were forgotten")
		}
	}
	if k.reads != 2 || len(said) != 1 {
		t.Errorf("read %d times, said %q", k.reads, said)
	}
	// it is tried again after a while, in case the fault was of the moment
	if !k.Revoked(chain, t0.Add(2*time.Minute)) || k.reads != 3 || len(said) != 1 {
		t.Errorf("read %d times, said %q", k.reads, said)
	}
}

// A list that has ended checks nothing, so it is not said to be held.
func TestAnEndedListIsNotSaidToBeHeld(t *testing.T) {
	root := newCA(t, "peer CA")
	path := filepath.Join(t.TempDir(), "psap.pem")
	keep(t, path, root.list(t, 1, t0.Add(-time.Hour), t0.Add(time.Hour)))
	k := NewListFile(path)
	if loaded, _, next := k.State(t0); !loaded || next.IsZero() {
		t.Fatal("not held", next)
	}
	if loaded, _, next := k.State(t0.Add(2 * time.Hour)); loaded || next.IsZero() {
		t.Error("an ended list is said to be held", next)
	}
}
