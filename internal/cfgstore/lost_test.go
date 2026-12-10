// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"errors"
	"os"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func lostCfg() config.Config {
	c := cfg(5060)
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.LoST = &config.LoST{Servers: []string{"http://198.51.100.50:3100/lost"}, InsecureHTTP: true, DefaultTrunk: "carrier-a"}
	c.Trunks[0].LoSTURIs = []string{"sip:psap@esrp.example.com"}
	return c
}

// A stored document with a key an older build does not know would keep that build from opening its store after a downgrade, so nothing with LoST
// routing is stored until the routing exists.
func TestAConfigurationWithLoSTIsNeverStored(t *testing.T) {
	s, _, _, dir := newStore(t)
	if err := lostCfg().Validate(); err != nil {
		t.Fatalf("the sample is not valid: %v", err)
	}
	if _, err := s.SetCandidate("alice", 0, lostCfg()); !errors.Is(err, render.ErrNotImplemented) {
		t.Errorf("SetCandidate: %v, want ErrNotImplemented", err)
	}
	for _, store := range []bool{true, false} {
		_, err := s.Import("alice", 0, store, func(config.Config) (config.Config, error) { return lostCfg(), nil })
		if !errors.Is(err, render.ErrNotImplemented) {
			t.Errorf("Import (store %v): %v, want ErrNotImplemented", store, err)
		}
	}
	// the trunk fields without the section are not valid at all
	orphan := lostCfg()
	orphan.LoST = nil
	if _, err := s.SetCandidate("alice", 0, orphan); !errors.Is(err, ErrInvalid) {
		t.Errorf("trunk LoST fields alone: %v, want ErrInvalid", err)
	}
	if _, _, ok := s.Candidate(); ok || s.CandidateRevision() != 0 {
		t.Error("a refused configuration became the candidate")
	}
	if files, err := os.ReadDir(dir); err != nil {
		t.Fatal(err)
	} else {
		for _, f := range files {
			if len(f.Name()) > len(cfgPrefix) && f.Name()[:len(cfgPrefix)] == cfgPrefix {
				t.Errorf("a document was written: %s", f.Name())
			}
		}
	}
}
