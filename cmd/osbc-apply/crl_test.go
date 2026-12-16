// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
)

func TestTheListsOfTheMSRPRelaysContextsAreReadAsTheyAreKept(t *testing.T) {
	urls := []string{"http://crl.example.com/a.crl"}
	c := config.Config{
		TLSContexts: []config.TLSContext{{Name: "sip", CAFile: "/a", CRLURLs: urls}, {Name: "relay", CAFile: "/b", CRLURLs: urls}, {Name: "trunk", CAFile: "/c", CRLURLs: urls}, {Name: "none", CAFile: "/d"}},
		MSRP:        &config.MSRP{TLSContext: "relay"},
		Trunks:      []config.Trunk{{Name: "x", MSRPTLSContext: "trunk"}},
	}
	got := map[string]bool{}
	for _, s := range crlSources(c) {
		got[s.Context] = s.Live
	}
	if len(got) != 3 || got["sip"] || !got["relay"] || !got["trunk"] {
		t.Errorf("%v", got)
	}
	// the profile names only the lists of the others
	if r := renderedLists(crlSources(c), map[string]bool{"sip": true, "relay": true, "trunk": true}); len(r) != 1 || r[0] != "sip" {
		t.Errorf("%v", r)
	}
}

// The directory of the lists can be entered by the relay's user; what is only the installer's is not for it to read.
func TestTheInstallersSourcesAreRootsAlone(t *testing.T) {
	dir := t.TempDir()
	if err := crl.WritePrivateSources(dir, []crl.Source{{Context: "a", URLs: []string{"http://crl.example.com/a"}, CAFile: "/a"}}, nil); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, crl.SourcesFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi.Mode(), err)
	}
	if srcs, _, err := crl.ReadSources(filepath.Join(dir, crl.SourcesFile)); err != nil || len(srcs) != 1 {
		t.Fatalf("%v %v", srcs, err)
	}
	main, err := os.ReadFile("main.go")
	if err != nil || !strings.Contains(string(main), "write(crl.FinalDir, srcs, crl.WritePrivateSources)") {
		t.Error("the apply does not write the installer's copy that way", err)
	}
}
