// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// change makes one change that succeeds (the role of a user, set to what it is).
func change(h *harness, tok string, _ any) resp {
	return h.do("PATCH", "/v1/users/carol", tok, UserPatchRequest{Role: auth.RoleViewer})
}

// A leaked token must not be able to change things as fast as a machine can send requests: each caller may make writeBurst changes at
// once and then one more every writeRefill. Reads and the login (which has its own limits) are not counted.
func TestAnAuthenticatedCallerCanNotChangeThingsWithoutLimit(t *testing.T) {
	h := newHarness(t)
	h.user("admin1", auth.RoleAdmin)
	h.user("admin2", auth.RoleAdmin)
	h.user("carol", auth.RoleViewer)
	tok1, tok2 := h.login("admin1"), h.login("admin2")

	for i := 0; i < writeBurst; i++ {
		if r := change(h, tok1, nil); r.status == 429 {
			t.Fatalf("change %d of the burst was refused: %s", i+1, r.body)
		}
	}
	r := change(h, tok1, nil)
	if r.status != 429 || r.errCode(t) != "rate_limited" {
		t.Fatalf("the change after the burst: %d %s", r.status, r.body)
	}
	if r.header.Get("Retry-After") == "" {
		t.Error("a refused change names when to try again")
	}
	if !strings.Contains(h.auditText(), "rate_limited") {
		t.Error("the refusal is not in the audit log")
	}
	// reads are not counted, another caller is not affected
	if r := h.do("GET", "/v1/me", tok1, nil); r.status != 200 {
		t.Errorf("a read while the writes are limited: %d", r.status)
	}
	if r := change(h, tok2, nil); r.status == 429 {
		t.Errorf("another caller was limited: %s", r.body)
	}
	// one more change is allowed after a refill
	h.clk.advance(writeRefill)
	if r := change(h, tok1, nil); r.status == 429 {
		t.Errorf("no change was allowed after a refill: %s", r.body)
	}
	if r := change(h, tok1, nil); r.status != 429 {
		t.Errorf("only one change was due: %d", r.status)
	}
	// a long pause refills the burst and no more
	h.clk.advance(time.Hour)
	for i := 0; i < writeBurst; i++ {
		if r := change(h, tok1, nil); r.status == 429 {
			t.Fatalf("after a pause, change %d was refused", i+1)
		}
	}
	if r := change(h, tok1, nil); r.status != 429 {
		t.Errorf("a pause gave more than the burst: %d", r.status)
	}
}

// A leaked API token of a user must not use up what the user may do: its allowance is its own, and the user can still revoke it.
func TestALeakedAPITokenCanNotStarveItsOwnersSessionOrItsOwnRevocation(t *testing.T) {
	h := newHarness(t)
	h.user("admin1", auth.RoleAdmin)
	h.user("carol", auth.RoleViewer)
	sess := h.login("admin1")
	cr := h.do("POST", "/v1/tokens", sess, TokenCreateRequest{Owner: "admin1", Name: "mon", Role: auth.RoleAdmin, TTLHours: 24})
	if cr.status != 201 && cr.status != 200 {
		t.Fatalf("token: %d %s", cr.status, cr.body)
	}
	api := cr.json(t)["token"].(string)
	info, _ := cr.json(t)["info"].(map[string]any)
	id, _ := info["id"].(string)
	for i := 0; i < writeBurst+5; i++ {
		h.do("PATCH", "/v1/users/carol", api, UserPatchRequest{Role: auth.RoleViewer})
	}
	if r := h.do("PATCH", "/v1/users/carol", api, UserPatchRequest{Role: auth.RoleViewer}); r.status != 429 {
		t.Fatalf("the token was not limited: %d", r.status)
	}
	if r := h.do("PATCH", "/v1/users/carol", sess, UserPatchRequest{Role: auth.RoleViewer}); r.status == 429 {
		t.Error("the owner's session was limited by the token")
	}
	if id == "" {
		t.Fatalf("the response does not carry the token's id: %s", cr.body)
	}
	if r := h.do("DELETE", "/v1/tokens/"+id, sess, nil); r.status != 204 {
		t.Errorf("the token could not be revoked: %d %s", r.status, r.body)
	}
}
