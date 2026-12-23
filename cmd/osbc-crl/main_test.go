// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
	"github.com/tftsr-llc/tftsr-osbc/internal/imagesteps"
)

func rig(t *testing.T) (staging, final, caFile, url string) {
	staging, final, _, caFile, url = rigWith(t)
	return
}

func rigWith(t *testing.T) (staging, final, sources, caFile, url string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	ca, _ := x509.ParseCertificate(der)
	list, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(24 * time.Hour)}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(list) }))
	t.Cleanup(srv.Close)
	base := t.TempDir()
	caFile = filepath.Join(base, "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	staging, final, sources = filepath.Join(base, "staging"), filepath.Join(base, "final"), filepath.Join(base, "sources")
	for _, d := range []string{staging, final, sources} {
		_ = os.Mkdir(d, 0o750)
	}
	return staging, final, sources, caFile, srv.URL
}

func TestTheFetcherStagesAndTheInstallerInstallsAndAsksTheSignallingServiceToLoad(t *testing.T) {
	staging, final, sources, caFile, url := rigWith(t)
	srcs := []crl.Source{{Context: "psap", URLs: []string{url}, CAFile: caFile}}
	_ = crl.WriteSources(sources, srcs, nil)
	_ = crl.WriteSources(final, srcs, []string{})
	run1 := t.TempDir()
	status := filepath.Join(run1, "fetch.json")
	var out, errb bytes.Buffer
	if code := run([]string{"fetch", "-staging", staging, "-sources", sources, "-status", status}, &out, &errb, nil, 1000); code != 0 {
		t.Fatalf("%d %s", code, errb.String())
	}
	var fs crl.FetchStatus
	b, _ := os.ReadFile(status) //nolint:gosec // a file of the test
	if err := json.Unmarshal(b, &fs); err != nil || len(fs.Entries) != 1 || fs.Entries[0].LastOK.IsZero() {
		t.Fatalf("%s %v", b, err)
	}
	var reloads int
	var reloadErr error
	reload := func() error { reloads++; return reloadErr }
	istatus := filepath.Join(t.TempDir(), "installed.json")
	install := func() int {
		return run([]string{"install", "-staging", staging, "-final", final, "-status", istatus, "-fetcher", ""}, &out, &errb, reload, 0)
	}
	if code := install(); code != 0 {
		t.Fatalf("%d %s", code, errb.String())
	}
	var is crl.InstallStatus
	b, _ = os.ReadFile(istatus) //nolint:gosec // a file of the test
	if err := json.Unmarshal(b, &is); err != nil || len(is.Kept) != 1 || reloads != 1 {
		t.Fatalf("%s %v %d", b, err, reloads)
	}
	// again: nothing changed, so the signalling service is not asked again
	_ = install()
	if reloads != 1 {
		t.Errorf("asked to load %d times", reloads)
	}
}

// A load that failed is asked for again at the next run, though the file is the one that was installed: until then the signalling service checks the old list.
func TestALoadThatFailedIsAskedForAgain(t *testing.T) {
	staging, final, sources, caFile, url := rigWith(t)
	srcs := []crl.Source{{Context: "psap", URLs: []string{url}, CAFile: caFile}}
	_ = crl.WriteSources(sources, srcs, nil)
	_ = crl.WriteSources(final, srcs, []string{})
	var out, errb bytes.Buffer
	_ = run([]string{"fetch", "-staging", staging, "-sources", sources, "-status", filepath.Join(t.TempDir(), "f.json")}, &out, &errb, nil, 1000)
	var reloads int
	reloadErr := os.ErrDeadlineExceeded
	reload := func() error { reloads++; return reloadErr }
	istatus := filepath.Join(t.TempDir(), "installed.json")
	install := func() int {
		return run([]string{"install", "-staging", staging, "-final", final, "-status", istatus, "-fetcher", ""}, &out, &errb, reload, 0)
	}
	if code := install(); code == 0 {
		t.Fatal("a load that failed was reported as done")
	}
	reloadErr = error(nil)
	if code := install(); code != 0 || reloads != 2 {
		t.Errorf("%d, asked %d times", code, reloads)
	}
	_ = install()
	if reloads != 2 {
		t.Errorf("asked again after it worked: %d", reloads)
	}
}

func TestTheInstallerFailsLoudlyWhenTheFetcherUserDoesNotExist(t *testing.T) {
	staging, final, _, _, _ := rigWith(t)
	var out, errb bytes.Buffer
	if code := run([]string{"install", "-staging", staging, "-final", final, "-status", filepath.Join(t.TempDir(), "s"), "-fetcher", "no-such-user-osbc"}, &out, &errb, func() error { return nil }, 0); code == 0 {
		t.Error("it went on without knowing whose directory it reads")
	}
}

func TestTheFetcherDoesNotRunAsRootAndTheInstallerOnlyAsRoot(t *testing.T) {
	staging, final, _, _ := rig(t)
	var out, errb bytes.Buffer
	if code := run([]string{"fetch", "-staging", staging, "-status", filepath.Join(t.TempDir(), "s")}, &out, &errb, nil, 0); code == 0 {
		t.Error("the fetcher ran as root")
	}
	if code := run([]string{"install", "-staging", staging, "-final", final, "-status", filepath.Join(t.TempDir(), "s"), "-fetcher", ""}, &out, &errb, func() error { return nil }, 1000); code == 0 {
		t.Error("the installer ran as an unprivileged user")
	}
	if code := run([]string{"bogus"}, &out, &errb, nil, 0); code != 2 {
		t.Errorf("%d", code)
	}
}

// The split of privilege is in the units: the program that talks to the network is an unprivileged user that cannot write what the signalling service reads,
// and the one that installs it has no network.
func TestTheUnitsKeepTheNetworkAndTheTrustApart(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", p)) //nolint:gosec // a file of the repository
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	fetch, install := read("packaging/sbc/osbc-crl-fetch.service"), read("packaging/sbc/osbc-crl-install.service")
	for _, want := range []string{"\nUser=osbc-crl\n", "\nExecStart=/usr/sbin/osbc-crl fetch\n", "\nReadWritePaths=/var/lib/osbc-crl-staging /var/lib/osbc-ocsp-staging /run/osbc-crl\n", "\nMemoryMax=", "\nIPAddressDeny=localhost link-local multicast\n", "\nNoNewPrivileges=yes\n", "\nCapabilityBoundingSet=\n", "\nProtectSystem=strict\n"} {
		if !strings.Contains(fetch, want) {
			t.Errorf("the fetch unit lacks %q", strings.TrimSpace(want))
		}
	}
	if strings.Contains(fetch, "/var/lib/osbc-crl ") || strings.Contains(fetch, "SupplementaryGroups") {
		t.Error("the fetcher can write what the signalling service reads, or is in a group of it")
	}
	for _, want := range []string{"\nExecStart=/usr/sbin/osbc-crl install\n", "\nIPAddressDeny=any\n", "\nPrivateNetwork=yes\n", "\nRestrictAddressFamilies=AF_UNIX\n", "\nReadWritePaths=/var/lib/osbc-crl /run/osbc-crl-installed\n"} {
		if !strings.Contains(install, want) {
			t.Errorf("the install unit lacks %q", strings.TrimSpace(want))
		}
	}
	if !strings.Contains(read("packaging/sbc/osbc-crl-install.path"), "\nPathChanged=/var/lib/osbc-crl-staging\n") || !strings.Contains(read("packaging/sbc/osbc-crl-fetch.timer"), "\nOnUnitActiveSec=1h\n") {
		t.Error("the path or the timer")
	}
	if !strings.Contains(read("packaging/sbc/osbc-tmpfiles.conf"), "d /var/lib/osbc-crl 0751 root kamailio -") || !strings.Contains(read("packaging/sbc/osbc-tmpfiles.conf"), "d /var/lib/osbc-crl-staging 0750 osbc-crl osbc-crl -") || !strings.Contains(read("packaging/sbc/osbc-tmpfiles.conf"), "d /var/lib/osbc-crl-sources 0750 root osbc-crl -") {
		t.Error("the directories")
	}
	if !strings.Contains(read("packaging/sbc/osbc-hardening.conf"), "\nExecReload=/usr/sbin/osbc-crl reload\n") {
		t.Error("a reload of the signalling service does not read the TLS profile")
	}
	cf, err := imagesteps.Text("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"./cmd/osbc-crl", "useradd --system --uid 253", "osbc-crl-fetch.timer", "osbc-crl-fetch.path", "osbc-crl-install.path", "osbc-crl-install.timer", "/usr/sbin/osbc-crl"} {
		if !strings.Contains(cf, want) {
			t.Errorf("the image lacks %q", want)
		}
	}
	if !strings.Contains(read("packaging/sbc/osbc-apply.service"), "/var/lib/osbc-crl-sources") || strings.Contains(read("packaging/sbc/osbc-apply.service"), "osbc-crl-staging") {
		t.Error("osbc-apply cannot write the sources")
	}
}

// kamcmd exits 0 when the service answers with a fault ("error: 500 - ..."): only the reply says whether the profile was read.
func TestAReloadIsDoneOnlyWhenTheServiceSaysSo(t *testing.T) {
	for _, c := range []struct {
		out string
		err error
		ok  bool
	}{
		{"Ok. TLS configuration reloaded.\n", nil, true},
		{"error: 500 - Error while loading TLS configuration file (consult server log)\n", nil, false},
		{"", nil, false},
		{"Ok. TLS configuration reloaded.\n", os.ErrDeadlineExceeded, false},
		{"Ok but", nil, false},
	} {
		if err := reloadResult([]byte(c.out), c.err); (err == nil) != c.ok {
			t.Errorf("%q %v: %v", c.out, c.err, err)
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"reload"}, &out, &errb, func() error { return os.ErrDeadlineExceeded }, 1000); code == 0 {
		t.Error("a failed reload exits 0")
	}
	if code := run([]string{"reload"}, &out, &errb, func() error { return nil }, 1000); code != 0 {
		t.Errorf("a good one exits %d", code)
	}
}

// A list the signalling service does not load (the MSRP relay reads it itself) is installed without asking it to load.
func TestAListReadAsItIsKeptAsksNobodyToLoad(t *testing.T) {
	staging, final, sources, caFile, url := rigWith(t)
	srcs := []crl.Source{{Context: "text", URLs: []string{url}, CAFile: caFile, Live: true}}
	_ = crl.WriteSources(sources, srcs, nil)
	_ = crl.WriteSources(final, srcs, []string{})
	var out, errb bytes.Buffer
	_ = run([]string{"fetch", "-staging", staging, "-sources", sources, "-status", filepath.Join(t.TempDir(), "f.json")}, &out, &errb, nil, 1000)
	reloads := 0
	code := run([]string{"install", "-staging", staging, "-final", final, "-status", filepath.Join(t.TempDir(), "i.json"), "-fetcher", ""}, &out, &errb, func() error { reloads++; return nil }, 0)
	if _, err := os.Stat(filepath.Join(final, "text.pem")); code != 0 || err != nil || reloads != 0 {
		t.Errorf("%d %v %d %s", code, err, reloads, errb.String())
	}
}
