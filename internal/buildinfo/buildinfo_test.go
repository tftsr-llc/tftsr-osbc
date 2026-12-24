// SPDX-License-Identifier: AGPL-3.0-only

package buildinfo

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestTheDefaultSourceIsThePublicRepositoryOfTheModule(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(mod), "\n")
	path := strings.TrimSpace(strings.TrimPrefix(first, "module "))
	if SourceURL != "https://"+path {
		t.Errorf("SourceURL %q is not the module path %q: a rename of the module must change the offer of the source with it", SourceURL, path)
	}
	if err := CheckSource(SourceURL); err != nil {
		t.Errorf("the default is not valid: %v", err)
	}
	if SPDX != "AGPL-3.0-only" {
		t.Errorf("SPDX %q", SPDX)
	}
}

func TestOnlyAPlainHTTPSLocationIsAnOfferOfTheSource(t *testing.T) {
	for _, ok := range []string{"https://github.com/tftsr-llc/tftsr-osbc", "https://git.example.org/acme/osbc-fork", "https://example.org:8443/src/osbc.tar.gz", "https://93.184.216.34/osbc", "https://[2606:4700:4700::1111]/osbc", "https://Example.ORG/x", "https://git.example.org/acme/osbc%20fork"} {
		if err := CheckSource(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", " ", "http://example.org/src", "ftp://example.org/src", "example.org/src", "https://", "https:///x", "//example.org/x",
		"https://user:pass@example.org/src", "https://user@example.org/src", "https://example.org/src?token=abc", "https://example.org/src#frag",
		"https://example.org/a b", "https://example.org/\x1b[31m", "https://example.org/\n", "https://example.org/\u202e", "https://exa mple.org/",
		"javascript:alert(1)", "https://example.org/" + strings.Repeat("a", 600),
		// hosts and characters a real offer never has
		"https://-/x", "https://_/x", "https://./x", "https://a..b/x", "https://example.org;evil/x", "https://example.org<script>/x",
		"https://example.org./x", "https://-a.example.org/x", "https://a-.example.org/x", "https://localhost/x", "https://intranet/x",
		"https://" + strings.Repeat("a", 64) + ".example.org/x", "https://example.org:99999/x", "https://example.org:0/x", "https://example.org:/x",
		"https://example.org:80a/x", "https://example.org/\"onmouseover=1", "https://example.org/<b>", "https://example.org/a>b", "https://example.org/a\\b",
		"https://example.org/{x}", "https://example.org/a|b", "https://example.org/a^b", "https://example.org/a`b", "HTTPS://example.org/x", "Https://example.org/x",
		"https://[fe80::1%25en0]/x", "https://127.0.0.1/x", "https://[::1]/x", "https://[::ffff:127.0.0.1]/x", "https://10.0.0.1/x", "https://192.168.1.1/x",
		"https://169.254.1.1/x", "https://0.0.0.0/x", "https://224.0.0.1/x", "https://[fc00::1]/x", "https://[ff02::1]/x", "https://example.org/%zz", "https://example.org/%",
		// numeric shorthand that browsers and resolvers turn into real addresses, and names that exist only on one network
		"https://127.1/x", "https://127.0.1/x", "https://0177.0.0.1/x", "https://0x7f.1/x", "https://10.1/x", "https://1.2.3/x", "https://example.123/x",
		"https://example.0x7f/x", "https://2130706433/x", "https://localhost.localdomain/x", "https://foo.local/x", "https://foo.internal/x",
		"https://foo.localhost/x", "https://foo.invalid/x", "https://foo.test/x", "https://router.home.arpa/x", "https://foo.localdomain/x",
		// addresses that are not routable on the public internet
		"https://100.64.0.1/x", "https://192.0.0.1/x", "https://192.0.2.1/x", "https://198.18.0.1/x", "https://198.51.100.1/x", "https://203.0.113.5/x",
		"https://240.0.0.1/x", "https://255.255.255.255/x", "https://[fec0::1]/x", "https://[64:ff9b::a00:1]/x", "https://[2001:db8::1]/x",
		"https://[100::1]/x", "https://192.88.99.1/x",
		// IPv6 that is not in the global unicast block, or is in a block set aside for protocols, documentation or translation
		"https://[3fff::1]/x", "https://[::7f00:1]/x", "https://[::127.0.0.1]/x", "https://[::ffff:0:7f00:1]/x", "https://[2001::1]/x",
		"https://[2001:2::1]/x", "https://[2001:10::1]/x", "https://[5f00::1]/x", "https://[100:0:0:1::1]/x", "https://[2002::1]/x", "https://[4000::1]/x",
		"https://foo.example/x", "https://foo.alt/x", "https://foo.onion/x",
	} {
		if err := CheckSource(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestTheDefaultVersionIsDev(t *testing.T) {
	if Version != "dev" {
		t.Errorf("Version %q: a build sets it at link time, the source says dev", Version)
	}
}

// The image's build must be able to set the offer of a modified build and must prove that it did: a misspelled -X path is ignored by the linker.
func TestTheImageBuildCanSetAndProveTheSourceOffer(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	cf := string(b)
	for _, want := range []string{"ARG OSBC_SOURCE_URL", "internal/buildinfo.SourceURL=", "osbc-api version", `source code: $OSBC_SOURCE_URL`} {
		if !strings.Contains(cf, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
}

// A perpetual license is judged against the build's major and release date, so the image must be able to carry both and must prove that
// they took effect (the linker ignores a -X it cannot place), and a release build must not be possible without them.
func TestTheImageBuildCarriesAndProvesTheVersionAndTheReleaseDate(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	cf := string(b)
	for _, want := range []string{
		"ARG OSBC_VERSION", "ARG OSBC_RELEASE_DATE", "ARG OSBC_RELEASE=", "internal/buildinfo.Version=", "internal/buildinfo.ReleaseDate=",
		`grep -qxF "osbc-api $OSBC_VERSION"`, `grep -qxF "released: $OSBC_RELEASE_DATE"`, `"$OSBC_RELEASE" = 1`, `"$OSBC_RELEASE" != 1`,
		"internal/buildinfo.TestRelease=1", `grep -q "^test release: "`,
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("packaging/sbc/Containerfile lacks %q", want)
		}
	}
}

func TestReleaseCheckBuildsWithTheVersionAndProvesIt(t *testing.T) {
	b, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	mk := string(b)
	if n := strings.Count(mk, "\nrelease-check:"); n != 1 {
		t.Errorf("release-check is defined %d times: a second definition replaces the first one's commands", n)
	}
	for _, want := range []string{"VERSION", "RELEASE_DATE", "internal/buildinfo", "-X $(BUILDINFO).Version=$(VERSION)", "-X $(BUILDINFO).ReleaseDate=$(RELEASE_DATE)", "osbc-api version", "OSBC_RELEASE=1 go test"} {
		if !strings.Contains(mk, want) {
			t.Errorf("the Makefile lacks %q", want)
		}
	}
}

func TestTheReasonSaysWhetherTheReleaseIsFarOrNotARelease(t *testing.T) {
	if err := CompatiblePeer("1.4.0", "1.9.0"); !errors.Is(err, ErrFarRelease) {
		t.Errorf("%v", err)
	}
	if err := CompatiblePeer("1.4.0", "v1.4.0"); err == nil || errors.Is(err, ErrFarRelease) {
		t.Errorf("%v", err)
	}
}

// Two nodes of a pair may run releases one apart (the rolling upgrade) and no more.
func TestPeersMayBeOneReleaseApartAndNoMore(t *testing.T) {
	for _, ok := range [][2]string{
		{"1.4.0", "1.4.0"}, {"1.4.2", "1.4.0"}, {"1.4.0", "1.5.3"}, {"1.5.0", "1.4.9"},
		{"dev", "1.4.0"}, {"1.4.0", "dev"}, {"1.4.0", ""}, {"", "1.4.0"}, // not a release number: a development build, or a peer that does not say
	} {
		if err := CompatiblePeer(ok[0], ok[1]); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][2]string{
		{"1.4.0", "1.6.0"}, {"1.6.0", "1.4.0"}, {"1.0.0", "1.9.0"}, {"1.4.0", "2.4.0"}, {"2.0.0", "1.9.0"},
		{"1.4.0", "1.4"}, {"1.4.0", "1.4.0.1"}, {"1.4.0", "x.y.z"}, {"1.4.0", "1.4.0\n"}, {"1.4.0", "-1.4.0"}, {"1.4.0", "1.4.99999999999"},
	} {
		if err := CompatiblePeer(bad[0], bad[1]); err == nil {
			t.Errorf("%v was taken", bad)
		}
	}
}
