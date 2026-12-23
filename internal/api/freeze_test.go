// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
)

type fakeFreeze struct {
	st     freeze.State
	lifted []string
}

func (f *fakeFreeze) State() freeze.State { return f.st }
func (f *fakeFreeze) LiftFor(actor string) time.Time {
	f.lifted = append(f.lifted, actor)
	f.st.Frozen = false
	return time.Unix(1_800_000_000, 0)
}

func TestOnlyAnAdministratorLiftsTheFreezeAndTypesTheWords(t *testing.T) {
	f := &fakeFreeze{st: freeze.State{Frozen: true, Reason: freeze.Releases, Release: "1.2.0", Peer: "1.3.0"}}
	h := newHarnessWith(t, func(d *Deps) { d.Freeze = f })
	ok := map[string]any{"confirm": "CHANGE DURING UPGRADE"}
	const lift = "/v1/config/freeze/lift"
	admin := h.login("alice")
	for _, who := range []string{"oscar", "vera"} {
		tok := h.login(who)
		if r := h.do("GET", "/v1/config/freeze", tok, nil); r.status != 200 || !strings.Contains(string(r.body), `"peer_release":"1.3.0"`) {
			t.Errorf("%s: %d %s", who, r.status, r.body)
		}
		if r := h.do("POST", lift, tok, ok); r.status != 403 {
			t.Errorf("%s lifts: %d", who, r.status)
		}
	}
	for _, b := range []string{"", "yes", "change during upgrade"} {
		if r := h.do("POST", lift, admin, map[string]any{"confirm": b}); r.status != 422 {
			t.Errorf("%q: %d", b, r.status)
		}
	}
	if len(f.lifted) != 0 {
		t.Fatalf("lifted by %q", f.lifted)
	}
	if r := h.do("POST", lift, admin, ok); r.status != 200 || len(f.lifted) != 1 || f.lifted[0] != "alice" {
		t.Errorf("%d %s, %q", r.status, r.body, f.lifted)
	}
	if a := h.auditText(); !strings.Contains(a, "config.freeze.lift") || !strings.Contains(a, `"why_frozen":"releases"`) {
		t.Errorf("the audit log:\n%s", a)
	}
	f.st = freeze.State{Release: "1.2.0"}
	if r := h.do("POST", lift, admin, ok); r.status != 409 || r.errCode(t) != "not_frozen" {
		t.Errorf("nothing to lift: %d %s", r.status, r.body)
	}
}

func TestAChangeOfAFrozenConfigurationSaysWhy(t *testing.T) {
	e, ok := configError(cfgstore.ErrFrozen)
	if !ok || e.Status != http.StatusConflict || e.Code != "frozen" || !strings.Contains(e.Message, "same release") {
		t.Errorf("%+v %v", e, ok)
	}
}
