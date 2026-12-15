// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Each testdata/plan/NAME.config.json is a configuration as an operator writes it, and NAME.plan.json is what it means to the call-processing model. The
// expected files are written by hand: a change to what a configuration compiles to is a change of behaviour and has to be made here on purpose.
func TestPlanOfTheExistingSchema(t *testing.T) {
	files, err := filepath.Glob("testdata/plan/*.config.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 3 {
		t.Fatalf("only %d plan fixtures", len(files))
	}
	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".config.json"), func(t *testing.T) {
			raw, err := os.ReadFile(f) // #nosec G304 -- a file of this package's testdata
			if err != nil {
				t.Fatal(err)
			}
			c, err := Parse(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Validate(); err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(strings.TrimSuffix(f, ".config.json") + ".plan.json") // #nosec G304 -- a file of this package's testdata
			if err != nil {
				t.Fatal(err)
			}
			var w bytes.Buffer
			if err := json.Compact(&w, want); err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(c.Plan())
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != w.String() {
				t.Errorf("plan of %s:\n got %s\nwant %s", f, got, w.String())
			}
		})
	}
}

// The implicit group of the allowed list must not be a name a trunk, or later a group, can have.
func TestTheAllowedGroupCannotBeATrunk(t *testing.T) {
	if nameRe.MatchString(AllowedGroup) {
		t.Errorf("%q is a valid name", AllowedGroup)
	}
}

// Compiling must not reorder or otherwise change the configuration it reads.
func TestPlanLeavesTheConfigurationAlone(t *testing.T) {
	c := Config{
		Listen: Listen{Address: "192.0.2.10", UDPPort: 5060},
		Trunks: []Trunk{{Name: "b", Host: "203.0.113.2", Port: 5060, Transport: "udp"}, {Name: "a", Host: "203.0.113.1", Port: 5060, Transport: "udp"}},
		Routes: []Route{{Name: "z", Prefix: "9", Trunk: "a"}, {Name: "y", Prefix: "1", Trunk: "b"}},
	}
	before, _ := json.Marshal(c)
	p := c.Plan()
	after, _ := json.Marshal(c)
	if !bytes.Equal(before, after) {
		t.Errorf("Plan changed the configuration: %s", after)
	}
	if p.Routing[0].Prefix != "1" || p.Routing[1].Prefix != "9" {
		t.Errorf("routing rules are ordered by prefix: %+v", p.Routing)
	}
}

func TestPlanHostsAreSortedAndListedOnce(t *testing.T) {
	c := Config{
		Listen:   Listen{Address: "192.0.2.10", UDPPort: 5060},
		Trunks:   []Trunk{{Name: "a", Host: "Zed.example.com", Port: 5060, Transport: "udp"}, {Name: "b", Host: "pbx.example.com", Port: 5060, Transport: "udp"}},
		Security: Security{AllowedSources: []string{"PBX.example.com", "cpe.example.com"}},
	}
	want := []string{"cpe.example.com", "pbx.example.com", "zed.example.com"}
	if got := c.Plan().Hosts(); !slices.Equal(got, want) {
		t.Errorf("hosts %v, want %v", got, want)
	}
}
