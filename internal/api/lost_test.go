// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func lostAPICfg() config.Config {
	c := testCfg(5060)
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.LoST = &config.LoST{Servers: []string{"http://198.51.100.50:3100/lost"}, InsecureHTTP: true, DefaultTrunk: "carrier-a"}
	return c
}

func TestAConfigurationWithLoSTIsAnError501(t *testing.T) {
	h, cs, _ := newConfigHarness(t)
	op := h.login("oscar")
	r := h.do("PUT", "/v1/config/candidate", op, CandidateRequest{Config: lostAPICfg()})
	if r.status != 501 || r.errCode(t) != "not_implemented" {
		t.Errorf("candidate: %d %s", r.status, r.body)
	}
	doc, err := configdoc.Export(lostAPICfg(), nil, fixedTime)
	if err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{false, true} {
		r = h.do("POST", "/v1/config/import", op, ImportRequest{Document: doc, DryRun: dry, IncludeHostBound: true})
		if r.status != 501 || r.errCode(t) != "not_implemented" {
			t.Errorf("import (dry run %v): %d %s", dry, r.status, r.body)
		}
	}
	if _, _, ok := cs.Candidate(); ok {
		t.Error("a refused configuration became the candidate")
	}
}

// The refusal of the renderer, should a configuration reach it, is the same answer and not a failed apply.
func TestARendererThatHasNotImplementedItIsAnError501(t *testing.T) {
	h, _, ra := newConfigHarness(t)
	ra.err = render.ErrNotImplemented
	op, admin := h.login("oscar"), h.login("alice")
	h.putCandidate(op, 0, 5060)
	r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	if r.status != 501 || r.errCode(t) != "not_implemented" {
		t.Errorf("%d %s", r.status, r.body)
	}
}
