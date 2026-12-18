// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestNoTopologyKeyWithoutTheSection(t *testing.T) {
	var log bytes.Buffer
	if k := topologyKey(t.TempDir(), config.Config{}, "", &log); k != "" || log.Len() != 0 {
		t.Errorf("%q %q", k, log.String())
	}
}

func TestAPairDerivesItsTopologyKeyFromTheSessionPasswordItSharesAndWritesNothing(t *testing.T) {
	pw, _ := ha.SessionPassword(bytes.Repeat([]byte{9, 8, 7, 6}, 8))
	root := t.TempDir()
	c := config.Config{TopologyHiding: &config.TopologyHiding{}, HA: &config.HA{}}
	var log bytes.Buffer
	k := topologyKey(root, c, pw, &log)
	want, _ := ha.TopologyKey(pw)
	if k != want || !hex64.MatchString(k) {
		t.Fatalf("%q, want %q (%s)", k, want, log.String())
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("a pair keeps no key file: %v", entries)
	}
	// a pair that could not read its password has no key (the configuration is then refused, never rendered without the masking)
	if k := topologyKey(root, c, "", &log); k != "" || !strings.Contains(log.String(), "topology") {
		t.Errorf("%q %q", k, log.String())
	}
}

func TestASingleSBCMakesItsTopologyKeyOnceAndKeepsIt(t *testing.T) {
	root := t.TempDir()
	c := config.Config{TopologyHiding: &config.TopologyHiding{}}
	var log bytes.Buffer
	a := topologyKey(root, c, "", &log)
	if !hex64.MatchString(a) || !render.GoodTopologyKey(a) {
		t.Fatalf("%q (%s)", a, log.String())
	}
	if b := topologyKey(root, c, "", &log); b != a {
		t.Errorf("the key changed between applies: %q %q", a, b)
	}
	fi, err := os.Stat(filepath.Join(root, topologyKeyPath))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the key file: %v %v", fi, err)
	}
	// the file holds the key and a line end, nothing else
	if b, _ := os.ReadFile(filepath.Join(root, topologyKeyPath)); string(b) != a+"\n" { //nolint:gosec // a path of the test's own directory
		t.Errorf("file: %q", b)
	}
	// another SBC has another key
	if other := topologyKey(t.TempDir(), c, "", &log); other == a {
		t.Error("two SBCs made the same key")
	}
}

func TestADamagedTopologyKeyFileIsReplacedAndSaidSo(t *testing.T) {
	root := t.TempDir()
	c := config.Config{TopologyHiding: &config.TopologyHiding{}}
	path := filepath.Join(root, topologyKeyPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"empty": "", "short": "abcd\n", "not hex": strings.Repeat("z", 64) + "\n", "two lines": strings.Repeat("a", 64) + "\nx\n"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var log bytes.Buffer
		k := topologyKey(root, c, "", &log)
		if !hex64.MatchString(k) || !strings.Contains(log.String(), "topology") {
			t.Errorf("%s: %q %q", name, k, log.String())
		}
		if b, _ := os.ReadFile(path); string(b) != k+"\n" { //nolint:gosec // a path of the test's own directory
			t.Errorf("%s: the file was not replaced: %q", name, b)
		}
	}
}

func TestATopologyKeyFileThatIsALinkIsNotFollowed(t *testing.T) {
	root := t.TempDir()
	c := config.Config{TopologyHiding: &config.TopologyHiding{}}
	path := filepath.Join(root, topologyKeyPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "elsewhere")
	if err := os.WriteFile(target, []byte(strings.Repeat("a", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	k := topologyKey(root, c, "", &log)
	if k == strings.Repeat("a", 64) {
		t.Fatal("the key came through a link")
	}
	if b, _ := os.ReadFile(target); string(b) != strings.Repeat("a", 64)+"\n" { //nolint:gosec // a path of the test's own directory
		t.Error("the file behind the link was written")
	}
}

// The runtime the applier renders with carries the key: a configuration that hides the topology is rendered with it, one that does not has none.
func TestTheRuntimeOfAnApplyCarriesTheTopologyKey(t *testing.T) {
	root := t.TempDir()
	var log bytes.Buffer
	rt := runtimeFor(root, &log)
	if got := rt(config.Config{}); got.TopologyKey != "" {
		t.Errorf("without the section: %q", got.TopologyKey)
	}
	c := config.Config{TopologyHiding: &config.TopologyHiding{}}
	got := rt(c)
	if !render.GoodTopologyKey(got.TopologyKey) {
		t.Fatalf("with the section: %q (%s)", got.TopologyKey, log.String())
	}
	if again := rt(c); again.TopologyKey != got.TopologyKey {
		t.Error("the key changed between two applies")
	}
}
