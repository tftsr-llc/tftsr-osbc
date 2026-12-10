// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func lostAPICfg() config.Config {
	c := testCfg(5060)
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.LoST = &config.LoST{Servers: []string{"http://198.51.100.50:3100/lost"}, InsecureHTTP: true, DefaultTrunk: "carrier-a"}
	return c
}

// LoST routing is active: a configuration with it is a candidate like any other.
func TestAConfigurationWithLoSTIsACandidate(t *testing.T) {
	h, cs, _ := newConfigHarness(t)
	op := h.login("oscar")
	if r := h.do("PUT", "/v1/config/candidate", op, CandidateRequest{Config: lostAPICfg()}); r.status != 200 {
		t.Errorf("candidate: %d %s", r.status, r.body)
	}
	if c, _, ok := cs.Candidate(); !ok || c.LoST == nil {
		t.Error("the candidate lacks the lost section")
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

func i3APICfg() config.Config {
	c := testCfg(5060)
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.I3Logging = &config.I3Logging{ElementID: "sbc1.example.com", AgencyID: "county.example.org", InsecureHTTP: true,
		Servers: []config.I3LogServer{{URL: "http://198.51.100.60/i3"}, {URL: "http://198.51.100.61/i3"}}}
	return c
}

// i3 logging is not implemented: the candidate is refused with 501 and nothing is stored.
func TestACandidateWithI3LoggingIsAnError501(t *testing.T) {
	h, cs, _ := newConfigHarness(t)
	op := h.login("oscar")
	r := h.do("PUT", "/v1/config/candidate", op, CandidateRequest{Config: i3APICfg()})
	if r.status != 501 || r.errCode(t) != "not_implemented" {
		t.Errorf("%d %s", r.status, r.body)
	}
	if _, _, ok := cs.Candidate(); ok {
		t.Error("a candidate was stored")
	}
}
