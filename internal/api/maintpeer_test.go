// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/replica"
)

type peerAsk struct {
	action string
	code   int
}

type peerRig struct {
	*harness
	asked []peerAsk
	err   error
	role  string
	info  func() HAInfo
}

// bodyFor is the body a route of the standby takes: a quiesce takes the code, a cancel none.
func bodyFor(path string) any {
	if strings.HasSuffix(path, "quiesce") {
		return map[string]any{}
	}
	return nil
}

func newPeerRig(t *testing.T) *peerRig {
	t.Helper()
	r := &peerRig{role: "active", info: pairInfo}
	r.harness = newHarnessWith(t, func(d *Deps) {
		d.Role = func() (string, bool, error) { return r.role, true, nil }
		d.HAInfo = func() HAInfo { return r.info() }
		d.PeerMaintenance = func(_ context.Context, action string, code int) error {
			r.asked = append(r.asked, peerAsk{action, code})
			return r.err
		}
	})
	return r
}

func TestTheActiveNodeQuiescesAndResumesItsStandbyAndItIsAudited(t *testing.T) {
	r := newPeerRig(t)
	admin := r.login("alice")
	res := r.do("POST", "/v1/maintenance/peer/quiesce", admin, map[string]any{})
	if res.status != 200 || res.json(t)["state"] != "done" || res.json(t)["code"] != float64(503) {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := r.do("POST", "/v1/maintenance/peer/quiesce", admin, map[string]any{"code": 486}); res.status != 200 || res.json(t)["code"] != float64(486) {
		t.Errorf("%d %s", res.status, res.body)
	}
	if res := r.do("POST", "/v1/maintenance/peer/cancel", admin, nil); res.status != 200 || res.json(t)["action"] != "resume" {
		t.Errorf("%d %s", res.status, res.body)
	}
	want := []peerAsk{{"quiesce", 503}, {"quiesce", 486}, {"resume", 0}}
	if len(r.asked) != 3 || r.asked[0] != want[0] || r.asked[1] != want[1] || r.asked[2] != want[2] {
		t.Errorf("%v", r.asked)
	}
	log := r.auditText()
	for _, w := range []string{"maintenance.peer.quiesce", "maintenance.peer.cancel", "486", "alice"} {
		if !strings.Contains(log, w) {
			t.Errorf("not in the audit log: %s", w)
		}
	}
}

func TestOnlyAnAdministratorAsksForTheStandbyToBeQuiesced(t *testing.T) {
	r := newPeerRig(t)
	for _, who := range []string{"oscar", "vera", "ada"} {
		for _, p := range []string{"/v1/maintenance/peer/quiesce", "/v1/maintenance/peer/cancel"} {
			if res := r.do("POST", p, r.login(who), bodyFor(p)); res.status != 403 {
				t.Errorf("%s %s: %d", who, p, res.status)
			}
		}
	}
	if res := r.do("POST", "/v1/maintenance/peer/quiesce", "", map[string]any{}); res.status != 401 {
		t.Errorf("no token: %d", res.status)
	}
	if len(r.asked) != 0 {
		t.Errorf("%v", r.asked)
	}
}

func TestTheStandbyIsNeverAskedFromAStandbyOrWhenTheRoleIsNotKnown(t *testing.T) {
	for _, role := range []string{"standby", "unknown", "promoting", ""} {
		r := newPeerRig(t)
		r.role = role
		for _, p := range []string{"/v1/maintenance/peer/quiesce", "/v1/maintenance/peer/cancel"} {
			res := r.do("POST", p, r.login("alice"), bodyFor(p))
			if res.status != 409 || !strings.Contains(string(res.body), "active node") {
				t.Errorf("%q %s: %d %s", role, p, res.status, res.body)
			}
		}
		if len(r.asked) != 0 {
			t.Errorf("%q: %v", role, r.asked)
		}
	}
	r := newPeerRig(t)
	r.srv.deps.Role = func() (string, bool, error) { return "", true, errors.New("no status") }
	if res := r.do("POST", "/v1/maintenance/peer/quiesce", r.login("alice"), map[string]any{}); res.status != 409 || len(r.asked) != 0 {
		t.Errorf("%d %s %v", res.status, res.body, r.asked)
	}
}

func TestAHostThatIsNotInAPairHasNoStandbyToAsk(t *testing.T) {
	h := newHarness(t)
	for _, p := range []string{"/v1/maintenance/peer/quiesce", "/v1/maintenance/peer/cancel"} {
		if res := h.do("POST", p, h.login("alice"), bodyFor(p)); res.status != 404 {
			t.Errorf("%s: %d %s", p, res.status, res.body)
		}
	}
	h2 := newHarnessWith(t, func(d *Deps) {
		d.PeerMaintenance = func(context.Context, string, int) error { t.Error("asked"); return nil }
		d.Role = func() (string, bool, error) { return "", false, nil }
	})
	if res := h2.do("POST", "/v1/maintenance/peer/quiesce", h2.login("alice"), map[string]any{}); res.status != 404 {
		t.Errorf("%d %s", res.status, res.body)
	}
}

func TestTheCodeOfAQuiesceOfTheStandbyIsOneOfTheAnswers(t *testing.T) {
	r := newPeerRig(t)
	for _, code := range []int{200, 603, 1, -5} {
		if res := r.do("POST", "/v1/maintenance/peer/quiesce", r.login("alice"), map[string]any{"code": code}); res.status != 422 {
			t.Errorf("%d: %d %s", code, res.status, res.body)
		}
	}
	if len(r.asked) != 0 {
		t.Errorf("%v", r.asked)
	}
}

func TestAStandbyThatIsNotThereIsSaidSoAndNothingIsSent(t *testing.T) {
	for name, c := range map[string]struct {
		mut  func(*HAInfo)
		path string
		want string
	}{
		"no path up":             {func(i *HAInfo) { i.Pair.Peer.Paths = []ha.PairPath{{Name: "link"}, {Name: "second"}} }, "quiesce", "not online"},
		"no paths":               {func(i *HAInfo) { i.Pair.Peer.Paths = nil }, "quiesce", "not online"},
		"no pair status":         {func(i *HAInfo) { i.Pair = nil }, "quiesce", "not known"},
		"a peer that is active":  {func(i *HAInfo) { i.Pair.Peer.Role = "active" }, "quiesce", "not the standby"},
		"a peer that is unknown": {func(i *HAInfo) { i.Pair.Peer.Role = "unknown" }, "quiesce", "not the standby"},
		"a resume with none up":  {func(i *HAInfo) { i.Pair.Peer.Paths = nil }, "cancel", "not online"},
	} {
		r := newPeerRig(t)
		r.info = func() HAInfo { i := pairInfo(); c.mut(&i); return i }
		res := r.do("POST", "/v1/maintenance/peer/"+c.path, r.login("alice"), bodyFor(c.path))
		if res.status != 409 || !strings.Contains(string(res.body), c.want) || len(r.asked) != 0 {
			t.Errorf("%s: %d %s %v", name, res.status, res.body, r.asked)
		}
	}
	// a resume is not held back by a peer that says it is active (taking calls again is always allowed), only by one that is not heard
	r := newPeerRig(t)
	r.info = func() HAInfo { i := pairInfo(); i.Pair.Peer.Role = "unknown"; return i }
	if res := r.do("POST", "/v1/maintenance/peer/cancel", r.login("alice"), nil); res.status != 200 {
		t.Errorf("%d %s", res.status, res.body)
	}
}

func TestWhatTheStandbyAnswersIsToldApart(t *testing.T) {
	r := newPeerRig(t)
	r.err = &replica.PeerRefused{Reason: "maint: the pair is not healthy (ha.peer.lost): the standby is not quiesced"}
	res := r.do("POST", "/v1/maintenance/peer/quiesce", r.login("alice"), map[string]any{})
	if res.status != 409 || !strings.Contains(string(res.body), "not healthy") || !strings.Contains(string(res.body), "refused") {
		t.Errorf("%d %s", res.status, res.body)
	}
	r.err = replica.ErrPeerUnreachable
	res = r.do("POST", "/v1/maintenance/peer/quiesce", r.login("alice"), map[string]any{})
	if res.status != 503 || !strings.Contains(string(res.body), "did not answer") {
		t.Errorf("%d %s", res.status, res.body)
	}
	r.err = errors.New("dial unix /run/osbc-ha-sync/control.sock: connect: no such file")
	res = r.do("POST", "/v1/maintenance/peer/cancel", r.login("alice"), nil)
	if res.status != 503 || strings.Contains(string(res.body), "/run/") {
		t.Errorf("%d %s", res.status, res.body)
	}
	if a := r.auditText(); !strings.Contains(a, "maintenance.peer.quiesce") {
		t.Errorf("a refused request is not in the audit log: %s", a)
	}
}

func TestOneRequestToTheStandbyAtATime(t *testing.T) {
	enter, block := make(chan struct{}), make(chan struct{})
	r := newPeerRig(t)
	r.srv.deps.PeerMaintenance = func(context.Context, string, int) error { enter <- struct{}{}; <-block; return nil }
	admin := r.login("alice")
	first := make(chan int, 1)
	go func() { first <- r.do("POST", "/v1/maintenance/peer/quiesce", admin, map[string]any{}).status }()
	<-enter
	if res := r.do("POST", "/v1/maintenance/peer/cancel", admin, nil); res.status != 409 || !strings.Contains(string(res.body), "busy") {
		t.Errorf("%d %s", res.status, res.body)
	}
	close(block)
	if s := <-first; s != 200 {
		t.Errorf("%d", s)
	}
}

// The standby's side: a command of the active node goes through the same helper and the same one-at-a-time rule as the operator's own, and its refusal is told as it is.
func TestTheStandbyCarriesOutACommandOfTheActiveNodeWithItsOwnHelper(t *testing.T) {
	r := newMaintRig(t)
	m := r.srv.deps.Maintenance
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, f) }
	if err := m.CarryOut("quiesce", 486, logf); err != nil {
		t.Fatal(err)
	}
	if err := m.CarryOut("resume", 0, logf); err != nil {
		t.Fatal(err)
	}
	if len(r.sbc.asked) != 2 || r.sbc.asked[0] != 486 || r.sbc.asked[1] != 0 {
		t.Errorf("%v", r.sbc.asked)
	}
	for _, c := range []int{0, 200, 603} {
		if err := m.CarryOut("quiesce", c, logf); err == nil || !strings.HasPrefix(err.Error(), "maint: ") {
			t.Errorf("%d: %v", c, err)
		}
	}
	if err := m.CarryOut("force", 0, logf); err == nil || !strings.HasPrefix(err.Error(), "maint: ") {
		t.Errorf("force: %v", err)
	}
	if len(r.sbc.asked) != 2 {
		t.Errorf("%v", r.sbc.asked)
	}
	// the helper's own refusal (the node is not a fresh standby, the pair is not healthy) is the answer
	r.sbc.err = refusedByHelper{errors.New("the pair is not healthy (ha.peer.lost): the standby is not quiesced")}
	if err := m.CarryOut("quiesce", 503, logf); err == nil || err.Error() != "maint: the pair is not healthy (ha.peer.lost): the standby is not quiesced" {
		t.Errorf("%v", err)
	}
	// what the host said stays in the log
	r.sbc.err = errors.New("open /var/lib/osbc-maint/state.json: disk full")
	if err := m.CarryOut("quiesce", 503, logf); err == nil || strings.Contains(err.Error(), "/var/lib") || !strings.HasPrefix(err.Error(), "maint: ") || len(logged) == 0 {
		t.Errorf("%v %v", err, logged)
	}
	// no helper
	if err := (&Maintenance{}).CarryOut("resume", 0, logf); err == nil || !strings.HasPrefix(err.Error(), "maint: ") {
		t.Errorf("%v", err)
	}
	var none *Maintenance
	if err := none.CarryOut("resume", 0, logf); err == nil {
		t.Error("a node with no maintenance carried it out")
	}
}

func TestTheStandbyWaitsForTheOneRequestItIsHandling(t *testing.T) {
	r := newMaintRig(t)
	r.sbc.entered, r.sbc.block = make(chan struct{}), make(chan struct{})
	first := make(chan int, 1)
	go func() { first <- r.do("POST", "/v1/maintenance/quiesce", r.login("alice"), map[string]any{}).status }()
	<-r.sbc.entered
	err := r.srv.deps.Maintenance.CarryOut("resume", 0, func(string, ...any) {})
	if err == nil || !strings.Contains(err.Error(), "another maintenance request") {
		t.Errorf("%v", err)
	}
	close(r.sbc.block)
	<-first
}
