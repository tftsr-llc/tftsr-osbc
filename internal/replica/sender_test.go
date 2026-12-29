// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

func pairConfig(port int) config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.20", UDPPort: 5060, TCPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"192.0.2.20"}},
		Trunks:    []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: port, Transport: "udp"}},
		Routes:    []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}},
		Interfaces: []config.Interface{
			{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
			{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
			{Name: "eno3", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
		},
		HA: &config.HA{NodeID: 1, Link: config.HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"}, Second: config.HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"},
			VIPs: []string{"192.0.2.20/24"}, Gateway: "192.0.2.1", OnFenceFailure: "hold"},
	}
}

type rig struct {
	s       *Sender
	cfg     *config.Config
	role    string
	roleErr error
	calls   []map[string]json.RawMessage
	sealed  []int // the indexes of the calls that were sent in the sealed class
	answer  func(op string) ([]byte, error)
	now     time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	c := pairConfig(5060)
	r := &rig{cfg: &c, role: "active", now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	r.answer = func(op string) ([]byte, error) { return []byte(`{"status":"ok"}`), nil }
	r.s = &Sender{
		Running: func() (config.Config, bool) {
			if r.cfg == nil {
				return config.Config{}, false
			}
			return *r.cfg, true
		},
		Role: func() (string, error) { return r.role, r.roleErr },
		Call: func(_ context.Context, req []byte) ([]byte, error) {
			var m map[string]json.RawMessage
			if len(req) > 0 && req[0] == ha.SealedClass {
				r.sealed = append(r.sealed, len(r.calls))
				req = req[1:]
			}
			if err := json.Unmarshal(req, &m); err != nil {
				t.Fatalf("a request that is not json: %v", err)
			}
			r.calls = append(r.calls, m)
			var op string
			_ = json.Unmarshal(m["op"], &op)
			return r.answer(op)
		},
		Now:  func() time.Time { return r.now },
		Logf: func(string, ...any) {},
	}
	return r
}

func (r *rig) ops() string {
	var o []string
	for _, c := range r.calls {
		var s string
		_ = json.Unmarshal(c["op"], &s)
		o = append(o, s)
	}
	return strings.Join(o, ",")
}

func (r *rig) step() { r.s.Step(context.Background()) }

func TestTheActiveNodePushesWhatRunsAndThenSaysApply(t *testing.T) {
	r := newRig(t)
	r.step()
	if r.ops() != "offer,apply" {
		t.Fatalf("%s", r.ops())
	}
	sh, _, _ := config.Split(*r.cfg)
	var d string
	_ = json.Unmarshal(r.calls[0]["digest"], &d)
	if d != sh.Digest() {
		t.Fatalf("the digest %s is not the shared part's %s", d, sh.Digest())
	}
	// what was sent as the shared part is the shared part, and nothing of the node's own
	parsed, err := config.ParseShared(strings.NewReader(string(r.calls[0]["shared"])))
	if err != nil || parsed.Digest() != d {
		t.Fatalf("the shared document: %v", err)
	}
	if strings.Contains(string(r.calls[0]["shared"]), "eno1") || strings.Contains(string(r.calls[0]["shared"]), "node_id") {
		t.Fatal("the node's own part went with it")
	}
	var d2 string
	_ = json.Unmarshal(r.calls[1]["digest"], &d2)
	if d2 != d {
		t.Fatal("the apply names another digest")
	}
	r.step()
	if len(r.calls) != 2 {
		t.Fatalf("it pushed again with nothing changed: %s", r.ops())
	}
}

func TestAChangeOfTheSharedPartIsPushedAndAChangeOfTheNodesOwnIsNot(t *testing.T) {
	r := newRig(t)
	r.step()
	r.cfg.Interfaces[1].Addresses = []string{"192.0.2.12/24", "192.0.2.13/24"}
	r.step()
	if len(r.calls) != 2 {
		t.Fatalf("a change of the interfaces was pushed: %s", r.ops())
	}
	r.cfg.Trunks[0].Port = 5070
	r.step()
	if r.ops() != "offer,apply,offer,apply" {
		t.Fatalf("%s", r.ops())
	}
}

func TestNothingIsPushedUnlessTheNodeIsActiveWithAPair(t *testing.T) {
	for name, mod := range map[string]func(*rig){
		"standby":   func(r *rig) { r.role = "standby" },
		"promoting": func(r *rig) { r.role = "promoting" },
		"unknown":   func(r *rig) { r.role = "unknown" },
		"no status": func(r *rig) { r.roleErr = errors.New("old") },
		"no config": func(r *rig) { r.cfg = nil },
		"no pair":   func(r *rig) { r.cfg.HA = nil },
	} {
		r := newRig(t)
		mod(r)
		r.step()
		if len(r.calls) != 0 {
			t.Errorf("%s: %s", name, r.ops())
		}
		if len(r.s.Conditions()) != 0 {
			t.Errorf("%s: alarms %v", name, r.s.Conditions())
		}
	}
}

func TestANodeThatBecomesActiveAgainPushesAgain(t *testing.T) {
	r := newRig(t)
	r.step()
	r.role = "standby"
	r.step()
	r.role = "active"
	r.step() // the other node may have run another configuration while this one was the standby
	if r.ops() != "offer,apply,offer,apply" {
		t.Fatalf("%s", r.ops())
	}
}

// The active node restarts first. Until it has the calls it had, the standby is not told to restart: it holds the only copies.
func TestTheStandbyIsNotToldToRestartWhileTheActiveNodeMissesCalls(t *testing.T) {
	r := newRig(t)
	why := "3 calls are missing"
	r.s.CallsMissing = func() string { return why }
	r.step()
	if r.ops() != "" {
		t.Fatalf("offered: %s", r.ops())
	}
	r.now = r.now.Add(time.Hour)
	r.step()
	found := false
	for _, c := range r.s.Conditions() {
		found = found || strings.Contains(c.Detail, why)
	}
	if !found {
		t.Errorf("no alarm says why: %+v", r.s.Conditions())
	}
	why = ""
	r.step()
	if r.ops() != "offer,apply" {
		t.Fatalf("%s", r.ops())
	}
}

func TestTheRoleIsReadAgainBeforeTheApply(t *testing.T) {
	r := newRig(t)
	r.answer = func(op string) ([]byte, error) {
		if op == "offer" {
			r.role = "standby" // the node lost its role while the offer was on its way
		}
		return []byte(`{"status":"staged"}`), nil
	}
	r.step()
	if r.ops() != "offer" {
		t.Fatalf("an apply was sent by a node that is no longer active: %s", r.ops())
	}
}

func TestARefusalIsAnAlarmWithItsReasonAndTheNextTryWaits(t *testing.T) {
	r := newRig(t)
	r.answer = func(string) ([]byte, error) {
		return nil, &ha.SyncRefused{Reason: PeerPrefix + "this node is not the standby of its pair"}
	}
	r.step()
	cs := r.s.Conditions()
	if len(cs) != 1 || cs[0].ID != "ha.replica.refused" || !strings.Contains(cs[0].Detail, "not the standby") {
		t.Fatalf("%+v", cs)
	}
	r.step() // at once: the back-off holds it
	if len(r.calls) != 1 {
		t.Fatalf("tried again at once: %s", r.ops())
	}
	r.now = r.now.Add(retryMin + time.Second)
	r.step()
	if len(r.calls) != 2 {
		t.Fatalf("did not try again after the wait: %s", r.ops())
	}
	// and the alarm goes with the success
	r.answer = func(string) ([]byte, error) { return []byte(`{}`), nil }
	r.now = r.now.Add(time.Hour)
	r.step()
	if len(r.s.Conditions()) != 0 {
		t.Fatalf("the alarm stayed: %+v", r.s.Conditions())
	}
}

func TestAStandbyThatCannotBeReachedIsBehindAfterAWhile(t *testing.T) {
	r := newRig(t)
	r.answer = func(string) ([]byte, error) {
		return nil, errors.New("ha: dial unix /run/osbc-ha-sync/sync.sock: connect: no such file")
	}
	r.step()
	if len(r.s.Conditions()) != 0 {
		t.Fatalf("an alarm at the first failure: %+v", r.s.Conditions())
	}
	r.now = r.now.Add(BehindAfter - 2*time.Second)
	r.step()
	if len(r.s.Conditions()) != 0 {
		t.Fatalf("an alarm before the time: %+v", r.s.Conditions())
	}
	r.now = r.now.Add(3 * time.Second)
	r.step()
	cs := r.s.Conditions()
	if len(cs) != 1 || cs[0].ID != "ha.replica.behind" {
		t.Fatalf("%+v", cs)
	}
	if strings.Contains(cs[0].Detail, "/run/") {
		t.Fatalf("the detail has a path: %q", cs[0].Detail)
	}
}

func TestTheBackOffGrowsAndIsCapped(t *testing.T) {
	r := newRig(t)
	r.answer = func(string) ([]byte, error) { return nil, errors.New("down") }
	var gaps []time.Duration
	last := r.now
	for i := 0; i < 12; i++ {
		before := len(r.calls)
		for len(r.calls) == before {
			r.now = r.now.Add(time.Second)
			r.step()
		}
		gaps = append(gaps, r.now.Sub(last))
		last = r.now
	}
	if gaps[1] <= gaps[0] || gaps[3] < 2*gaps[2]-2*time.Second || gaps[len(gaps)-1] > retryMax+2*time.Second {
		t.Fatalf("%v", gaps)
	}
}

func TestAnOutcomeThatIsNotKnownIsAskedAgainWithTheSameOffer(t *testing.T) {
	r := newRig(t)
	n := 0
	r.answer = func(op string) ([]byte, error) {
		n++
		if n == 2 { // the apply timed out on the way
			return nil, &ha.SyncRefused{Reason: PeerPrefix + "timed out: the outcome is not known"}
		}
		return []byte(`{}`), nil
	}
	r.step()
	r.now = r.now.Add(retryMin + time.Second)
	r.step()
	if r.ops() != "offer,apply,offer,apply" {
		t.Fatalf("%s", r.ops())
	}
	if len(r.s.Conditions()) != 0 {
		t.Fatalf("%+v", r.s.Conditions())
	}
}

func TestAFailureOfTheRelayIsNotARefusalAndKeepsHostTextOutOfTheAlarm(t *testing.T) {
	for _, why := range []string{UnreachablePrefix + "dial tcp 192.0.2.2:7912: no route to host", PeerPrefix + "busy: an earlier request is still running", "something odd from the relay"} {
		r := newRig(t)
		r.answer = func(string) ([]byte, error) { return nil, &ha.SyncRefused{Reason: why} }
		r.step()
		if len(r.s.Conditions()) != 0 {
			t.Fatalf("%q: an alarm at once: %+v", why, r.s.Conditions())
		}
		r.now = r.now.Add(BehindAfter + time.Second)
		r.step()
		cs := r.s.Conditions()
		if len(cs) != 1 || cs[0].ID != BehindID || strings.Contains(cs[0].Detail, "192.0.2") {
			t.Fatalf("%q: %+v", why, cs)
		}
	}
}

func TestAStandbyThatDriftedIsOfferedTheSameAgainAfterAWhile(t *testing.T) {
	r := newRig(t)
	r.step()
	r.now = r.now.Add(ReofferEvery - time.Second)
	r.step()
	if len(r.calls) != 2 {
		t.Fatalf("early: %s", r.ops())
	}
	r.now = r.now.Add(2 * time.Second)
	r.step()
	if r.ops() != "offer,apply,offer,apply" {
		t.Fatalf("%s", r.ops())
	}
	// and when it then cannot be done, the standby is behind
	r.answer = func(string) ([]byte, error) { return nil, errors.New("down") }
	r.now = r.now.Add(ReofferEvery + time.Second)
	r.step()
	r.now = r.now.Add(BehindAfter + time.Second)
	r.step()
	if cs := r.s.Conditions(); len(cs) != 1 || cs[0].ID != BehindID {
		t.Fatalf("%+v", cs)
	}
}

func TestANewChangeDoesNotWaitOutTheOldBackOff(t *testing.T) {
	r := newRig(t)
	r.answer = func(string) ([]byte, error) { return nil, errors.New("down") }
	r.step()
	r.step()
	if len(r.calls) != 1 {
		t.Fatal("no back-off")
	}
	r.cfg.Trunks[0].Port = 5071
	r.step()
	if len(r.calls) != 2 {
		t.Fatalf("a new change waited: %s", r.ops())
	}
}

func TestARefusalThatOnlyHasAWordOfAPassingConditionIsStillARefusal(t *testing.T) {
	r := newRig(t)
	r.answer = func(string) ([]byte, error) {
		return nil, &ha.SyncRefused{Reason: PeerPrefix + "cfgstore: the configuration is not valid: the trunk busy-carrier has no host"}
	}
	r.step()
	if cs := r.s.Conditions(); len(cs) != 1 || cs[0].ID != RefusedID {
		t.Fatalf("%+v", cs)
	}
}

// The active node says which release it runs with every offer: a standby more than one release away refuses it.
func TestTheOfferSaysTheRelease(t *testing.T) {
	r := newRig(t)
	r.s.Release = "1.5.0"
	r.step()
	var rel string
	if err := json.Unmarshal(r.calls[0]["release"], &rel); err != nil || rel != "1.5.0" {
		t.Fatalf("%q %v", rel, err)
	}
	if _, ok := r.calls[1]["release"]; ok {
		t.Error("the apply carries a release too")
	}
	r = newRig(t) // without one (a development build), nothing is said
	r.step()
	if _, ok := r.calls[0]["release"]; ok {
		t.Error("an empty release was sent")
	}
}

// A standby of the release before this field refuses an offer with a field it does not know: the active node then offers without it, and keeps doing so.
func TestAnOfferIsMadeAgainWithoutTheReleaseToAStandbyThatDoesNotKnowIt(t *testing.T) {
	r := newRig(t)
	r.s.Release = "1.5.0"
	r.answer = func(op string) ([]byte, error) {
		if _, ok := r.calls[len(r.calls)-1]["release"]; ok {
			return nil, &ha.SyncRefused{Reason: PeerPrefix + "the request is not a replication request"}
		}
		return []byte(`{"status":"ok"}`), nil
	}
	r.step()
	if r.ops() != "offer,offer,apply" {
		t.Fatalf("%s", r.ops())
	}
	if _, ok := r.calls[1]["release"]; ok {
		t.Error("the second offer still has the release")
	}
	if cs := r.s.Conditions(); len(cs) != 0 {
		t.Errorf("an alarm for it: %v", cs)
	}
	// a later change is offered without the release at once
	c := *r.cfg
	c.Routes = append(c.Routes, config.Route{Name: "us2", Prefix: "2", Trunk: "carrier-a"})
	r.cfg = &c
	n := len(r.calls)
	r.now = r.now.Add(time.Minute)
	r.step()
	if _, ok := r.calls[n]["release"]; ok {
		t.Error("the release was sent again to a standby that cannot take it")
	}
	// any other refusal is not retried
	r = newRig(t)
	r.s.Release = "1.5.0"
	r.answer = func(op string) ([]byte, error) { return nil, &ha.SyncRefused{Reason: PeerPrefix + "release: too far"} }
	r.step()
	if r.ops() != "offer" || len(r.s.Conditions()) == 0 {
		t.Errorf("%s %v", r.ops(), r.s.Conditions())
	}
}

func TestWhatTheStandbySaysOfItselfIsHeard(t *testing.T) {
	r := newRig(t)
	var got []string
	r.s.Heard = func(rel string, up bool) { got = append(got, fmt.Sprint(rel, " ", up)) }
	r.answer = func(op string) ([]byte, error) {
		if op == "offer" {
			return []byte(`{"status":"staged","release":"1.3.0","upgrading":true}`), nil
		}
		return []byte(`{"status":"applied"}`), nil // a standby of before
	}
	r.step()
	if strings.Join(got, ",") != "1.3.0 true, false" {
		t.Errorf("%q", got)
	}
}
