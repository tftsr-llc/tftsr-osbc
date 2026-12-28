// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgradeweb"
)

// haCfg is testCfg as node 1 of a pair.
func haCfg(port int) config.Config {
	c := testCfg(port)
	c.Listen.Address = "192.0.2.20"
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20"}
	c.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
		{Name: "eno3", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
	}
	c.HA = &config.HA{
		NodeID: 1, Link: config.HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"}, Second: config.HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"},
		VIPs: []string{"192.0.2.20/24"}, Gateway: "192.0.2.1", OnFenceFailure: "hold",
	}
	return c
}

func TestAnHAChangeThatRestartsTheRelayTakesThePhrase(t *testing.T) {
	const phrase = "3 CALLS LOSE THEIR AUDIO"
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), &recordingApplier{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	loss := ha.AudioLoss{Calls: 3, Emergency: -1}
	h := newHarnessWith(t, func(d *Deps) { d.AudioAtRisk = func() ha.AudioLoss { return loss } }, ConfigRoutes(cs)...)
	cs.SetClock(h.clk.now)
	admin, op := h.login("alice"), h.login("oscar")
	// a change that leaves the pair's settings alone is not asked about
	h.putCandidate(op, 0, 5060)
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.do("PUT", "/v1/config/candidate", op, CandidateRequest{Revision: 1, Config: haCfg(5060)}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	for _, said := range []string{"", "yes", "2 CALLS LOSE THEIR AUDIO", "CALLS MAY LOSE THEIR AUDIO"} {
		r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2, ConfirmAudio: said})
		if r.status != 409 || r.errCode(t) != "audio_at_risk" || !strings.Contains(string(r.body), phrase) || !strings.Contains(string(r.body), "911") {
			t.Fatalf("%q: %d %s", said, r.status, r.body)
		}
		if e := h.records(1)[0]; e.Detail["audio_calls"] != "3" || e.Detail["audio_emergency_calls"] != "unknown" || e.Detail["confirmed"] != "" {
			t.Fatalf("%q: %+v", said, e)
		}
	}
	if len(cs.Versions()) != 1 {
		t.Fatal("committed all the same")
	}
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2, ConfirmAudio: phrase}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if e := h.records(1)[0]; e.Detail["confirmed"] != phrase || e.Detail["audio_calls"] != "3" {
		t.Fatalf("%+v", e)
	}
	// any change of the relay's file asks, and so does a change of the addresses of a heartbeat path, which holds the pair on one path
	for i, change := range []func(*config.Config){
		func(c *config.Config) { c.RTPEngine.MediaAddresses = []string{"192.0.2.11"} },
		func(c *config.Config) { c.HA.Link.Local = "172.16.0.5" },
		func(c *config.Config) { c.HA.Second.Peer = "10.0.0.7" },
	} {
		to := haCfg(5060)
		change(&to)
		if got := (&configHandlers{cs: cs}).cutsAudio(haCfg(5060), to); !got {
			t.Errorf("change %d is not asked about", i)
		}
	}
	// and the way back, which restarts the relay again
	first := cs.Versions()[len(cs.Versions())-1].N
	if r := h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: first}); r.status != 409 || r.errCode(t) != "audio_at_risk" {
		t.Fatalf("%d %s", r.status, r.body)
	}
	loss = ha.AudioLoss{}
	if r := h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: first}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

// A change that narrows where the media ports take audio from (media_networks) cuts calls that are up, without a restart of anything: it takes the phrase of a restart
// of the relay, on a commit and on a rollback. A widening does not, and neither does anything while no call is up.
func TestAChangeThatNarrowsTheMediaPortsTakesThePhrase(t *testing.T) {
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), &recordingApplier{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	var loss ha.AudioLoss
	h := newHarnessWith(t, func(d *Deps) { d.AudioAtRisk = func() ha.AudioLoss { return loss } }, ConfigRoutes(cs)...)
	cs.SetClock(h.clk.now)
	admin, op := h.login("alice"), h.login("oscar")
	cfg := func(nets ...string) config.Config {
		c := haCfg(5060)
		c.HA = nil
		c.Interfaces = c.Interfaces[:2]
		c.Listen.Address, c.RTPEngine.MediaAddresses = "192.0.2.10", []string{"192.0.2.11"}
		c.Security.AllowedSources, c.Classification = nil, nil
		for i := range c.Trunks {
			c.Trunks[i].MediaNetworks, c.Trunks[i].MediaFromSIP = nets, len(nets) == 0
		}
		return c
	}
	revision := func() int {
		t.Helper()
		return int(h.do("GET", "/v1/config/candidate", op, nil).json(t)["revision"].(float64))
	}
	commit := func(c config.Config, said string) resp {
		t.Helper()
		if r := h.do("PUT", "/v1/config/candidate", op, CandidateRequest{Revision: revision(), Config: c}); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: revision(), ConfirmAudio: said})
		if r.status != 200 {
			if d := h.do("DELETE", "/v1/config/candidate?revision="+strconv.Itoa(revision()), op, nil); d.status != 204 {
				t.Fatalf("%d %s", d.status, d.body)
			}
		}
		return r
	}
	ok := func(r resp) {
		t.Helper()
		if r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	asked := func(r resp, phrase string) {
		t.Helper()
		if r.status != 409 || r.errCode(t) != "audio_at_risk" || !strings.Contains(string(r.body), phrase) || !strings.Contains(string(r.body), "media_networks") {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	ok(commit(cfg(), ""))
	// no calls up: no phrase
	ok(commit(cfg("10.1.0.0/24"), ""))
	ok(commit(cfg(), ""))
	loss = ha.AudioLoss{Calls: 3, Emergency: -1}
	asked(commit(cfg("10.1.0.0/24"), ""), "3 CALLS LOSE THEIR AUDIO")
	asked(commit(cfg("10.1.0.0/24"), "yes"), "3 CALLS LOSE THEIR AUDIO")
	ok(commit(cfg("10.1.0.0/24"), "3 CALLS LOSE THEIR AUDIO"))
	if e := h.records(1)[0]; e.Detail["confirmed"] != "3 CALLS LOSE THEIR AUDIO" || e.Detail["audio_calls"] != "3" {
		t.Fatalf("%+v", e)
	}
	narrowed := cs.Versions()[0].N     // the newest is first
	ok(commit(cfg("10.1.0.0/16"), "")) // a widening
	asked(h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: narrowed}), "3 CALLS LOSE THEIR AUDIO")
	// the count of calls cannot be read
	loss = ha.AudioLoss{Calls: -1, Emergency: -1}
	asked(commit(cfg("10.2.0.0/24"), ""), "CALLS MAY LOSE THEIR AUDIO")
	ok(h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: narrowed, ConfirmAudio: "CALLS MAY LOSE THEIR AUDIO"}))
}

func TestAnUpgradeThatEndsCallsSaysHowManyAndRecordsIt(t *testing.T) {
	dir := t.TempDir()
	h := newHarnessWith(t, func(d *Deps) {
		d.Upgrade = &upgradeweb.Stager{Dir: dir, MaxSize: 1 << 20}
		d.AudioAtRisk = func() ha.AudioLoss { return ha.AudioLoss{Calls: 4, Emergency: -1} }
	})
	tok := h.login("alice")
	sha := stageImage(t, h, tok, []byte("image"))
	r := h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha, "drop_calls": true})
	if r.status != 400 || !strings.Contains(string(r.body), "4 calls lose their audio") || !strings.Contains(string(r.body), "911") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	r = h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha, "drop_calls": true, "confirm": upgradeDropConfirmation})
	if r.status != 409 || r.errCode(t) != "audio_at_risk" || !strings.Contains(string(r.body), "4 CALLS LOSE THEIR AUDIO") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	r = h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha, "drop_calls": true, "confirm": upgradeDropConfirmation, "confirm_audio": "4 CALLS LOSE THEIR AUDIO"})
	if e := h.records(1)[0]; r.status != 200 || e.Detail["confirmed"] != "4 CALLS LOSE THEIR AUDIO" || e.Detail["audio_calls"] != "4" || e.Detail["drop_calls"] != "true" {
		t.Fatalf("%d %s %+v", r.status, r.body, e)
	}
}

func TestThe911PhraseIsTakenAndRecordedForAnUpgrade(t *testing.T) {
	dir := t.TempDir()
	h := newHarnessWith(t, func(d *Deps) {
		d.Upgrade = &upgradeweb.Stager{Dir: dir, MaxSize: 1 << 20}
		d.AudioAtRisk = func() ha.AudioLoss { return ha.AudioLoss{Calls: 1, Emergency: 1, Leftovers: 1, SOS: true} }
	})
	tok := h.login("alice")
	sha := stageImage(t, h, tok, []byte("image"))
	ask := map[string]any{"sha256": sha, "drop_calls": true, "confirm": upgradeDropConfirmation, "confirm_audio": "1 CALL LOSES ITS AUDIO"}
	if r := h.do("POST", "/v1/upgrade/apply", tok, ask); r.status != 409 || !strings.Contains(string(r.body), "CUT THE 911 AUDIO IF IN USE") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	ask["confirm_audio"] = "CUT THE 911 AUDIO IF IN USE"
	r := h.do("POST", "/v1/upgrade/apply", tok, ask)
	if e := h.records(1)[0]; r.status != 200 || e.Detail["confirmed"] != "CUT THE 911 AUDIO IF IN USE" {
		t.Fatalf("%d %s %+v", r.status, r.body, e)
	}
}
