// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// pairCfg is testCfg for node 1 of a pair.
func pairCfg() config.Config {
	c := testCfg(5060)
	c.Listen.Address, c.RTPEngine.MediaAddresses = "192.0.2.20", []string{"192.0.2.20"}
	c.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
		{Name: "eno3", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
	}
	c.HA = &config.HA{NodeID: 1, Link: config.HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"}, Second: config.HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"}, VIPs: []string{"192.0.2.20/24"}, Gateway: "192.0.2.1", OnFenceFailure: "hold",
		Fence: &config.HAFence{Method: config.FenceIPMI, Address: "10.0.0.9", User: "fence", CredentialsFile: "/etc/osbc-ha/fence.cred", SystemGUID: "4c4c4544-0042-3510-8052-b9c04f4d3044"}} //nolint:gosec // the path of a file, no credential
	return c
}

// The person who commits a fence hears it when it could not be checked that the fence is not of this very node.
func TestACommitSaysThatTheFenceCouldNotBeChecked(t *testing.T) {
	h, _, _ := newConfigHarness(t) // nobody to ask what machine this is
	admin := h.login("alice")
	c := pairCfg()
	commit := func(port int) string {
		t.Helper()
		c.Trunks[0].Port = port
		rev := h.do("GET", "/v1/config/candidate", admin, nil).json(t)["revision"]
		r := h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Revision: int(rev.(float64)), Config: c})
		if r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		r = h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: int(r.json(t)["revision"].(float64))})
		if r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		w, _ := r.json(t)["warning"].(string)
		return w
	}
	if w := commit(5060); !strings.Contains(w, "could not be checked") || !strings.Contains(w, "Form a pair") {
		t.Errorf("%q", w)
	}
	if w := commit(5061); w != "" {
		t.Errorf("a change of a trunk: %q", w)
	}
	recs, err := audit.Read(h.dir, h.key, 50)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if r.Detail["fence"] == "not_checked" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d audit records say so", n)
	}
}
