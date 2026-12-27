// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
	"github.com/tftsr-llc/tftsr-osbc/internal/upgradeweb"
)

func upgradeHarness(t *testing.T, role string) (*harness, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) {
		d.Upgrade = &upgradeweb.Stager{Dir: dir, MaxSize: 1 << 20}
		if role != "" {
			d.Role = func() (string, bool, error) { return role, true, nil }
		}
	})
	return h, dir
}

func chunk(off int64, data []byte) map[string]any {
	return map[string]any{"offset": off, "data": base64.StdEncoding.EncodeToString(data)}
}

func stageImage(t *testing.T, h *harness, tok string, img []byte) string {
	t.Helper()
	if r := h.do("POST", "/v1/upgrade/upload/begin", tok, nil); r.status != 200 {
		t.Fatalf("begin: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/upgrade/upload/chunk", tok, chunk(0, img)); r.status != 200 {
		t.Fatalf("chunk: %d %s", r.status, r.body)
	}
	r := h.do("POST", "/v1/upgrade/upload/finish", tok, nil)
	if r.status != 200 {
		t.Fatalf("finish: %d %s", r.status, r.body)
	}
	sum := sha256.Sum256(img)
	if got := r.json(t)["sha256"]; got != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash %v", got)
	}
	return hex.EncodeToString(sum[:])
}

func TestOnlyAnAdministratorReachesTheUpgradeRoutes(t *testing.T) {
	h, _ := upgradeHarness(t, "")
	for _, route := range [][2]string{{"GET", "/v1/upgrade"}, {"POST", "/v1/upgrade/upload/begin"}, {"POST", "/v1/upgrade/upload/finish"}, {"DELETE", "/v1/upgrade/medium"}} {
		for _, who := range []string{"oscar", "vera", "ada"} {
			if r := h.do(route[0], route[1], h.login(who), nil); r.status != 403 {
				t.Errorf("%s %s as %s: %d", route[0], route[1], who, r.status)
			}
		}
		if r := h.do(route[0], route[1], "", nil); r.status != 401 {
			t.Errorf("%s %s without a token: %d", route[0], route[1], r.status)
		}
	}
}

func TestUpgradeIsNotAvailableWithoutTheHelper(t *testing.T) {
	h := newHarness(t)
	if r := h.do("GET", "/v1/upgrade", h.login("alice"), nil); r.status != 404 || r.errCode(t) != "not_available" {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestAnImageIsStagedInChunksAndTheStateSaysSo(t *testing.T) {
	h, _ := upgradeHarness(t, "standby")
	tok := h.login("alice")
	sha := stageImage(t, h, tok, []byte(strings.Repeat("release", 500)))
	j := h.do("GET", "/v1/upgrade", tok, nil).json(t)
	m, _ := j["medium"].(map[string]any)
	if m["sha256"] != sha || m["size"] != float64(3500) {
		t.Errorf("medium %v", m)
	}
	if j["max_size"] != float64(1<<20) || j["chunk_size"] != float64(upgradeweb.MaxChunk) {
		t.Errorf("limits %v %v", j["max_size"], j["chunk_size"])
	}
	if !strings.Contains(h.auditText(), "image.finish") {
		t.Error("the end of the upload is not in the audit log")
	}
	if r := h.do("DELETE", "/v1/upgrade/medium", tok, nil); r.status != 204 && r.status != 200 {
		t.Errorf("discard: %d", r.status)
	}
	if m, _ := h.do("GET", "/v1/upgrade", tok, nil).json(t)["medium"]; m != nil {
		t.Errorf("still staged: %v", m)
	}
}

func TestBadChunksAreRefused(t *testing.T) {
	h, _ := upgradeHarness(t, "")
	tok := h.login("alice")
	if r := h.do("POST", "/v1/upgrade/upload/chunk", tok, chunk(0, []byte("x"))); r.status != 409 {
		t.Errorf("no upload begun: %d", r.status)
	}
	h.do("POST", "/v1/upgrade/upload/begin", tok, nil)
	if r := h.do("POST", "/v1/upgrade/upload/chunk", tok, map[string]any{"offset": 0, "data": "!!!not base64"}); r.status != 400 {
		t.Errorf("bad base64: %d", r.status)
	}
	if r := h.do("POST", "/v1/upgrade/upload/chunk", tok, chunk(0, nil)); r.status != 400 {
		t.Errorf("an empty chunk: %d", r.status)
	}
	if r := h.do("POST", "/v1/upgrade/upload/chunk", tok, chunk(0, []byte("abc"))); r.status != 200 {
		t.Errorf("a good chunk: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/upgrade/upload/chunk", tok, chunk(7, []byte("abc"))); r.status != 409 {
		t.Errorf("a chunk at the wrong offset: %d", r.status)
	}
	if r := h.do("POST", "/v1/upgrade/upload/chunk", tok, chunk(3, make([]byte, 2<<20))); r.status != 413 {
		t.Errorf("past the largest image: %d", r.status)
	}
	if r := h.do("POST", "/v1/upgrade/upload/chunk", tok, map[string]any{"offset": -1, "data": "YQ=="}); r.status != 400 {
		t.Errorf("a negative offset: %d", r.status)
	}
}

func TestVerifyAndApplyNeedTheStagedImageAndAskFirst(t *testing.T) {
	h, dir := upgradeHarness(t, "standby")
	tok := h.login("alice")
	if r := h.do("POST", "/v1/upgrade/verify", tok, map[string]any{"sha256": strings.Repeat("a", 64)}); r.status != 409 {
		t.Errorf("nothing staged: %d %s", r.status, r.body)
	}
	sha := stageImage(t, h, tok, []byte("image"))
	if r := h.do("POST", "/v1/upgrade/verify", tok, map[string]any{"sha256": strings.Repeat("b", 64)}); r.status != 409 {
		t.Errorf("another image: %d", r.status)
	}
	if r := h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha}); r.status != 400 {
		t.Errorf("no confirmation: %d", r.status)
	}
	if r := h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha, "confirm": "yes"}); r.status != 400 {
		t.Errorf("a wrong confirmation: %d", r.status)
	}
	if r := h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha, "confirm": "UPGRADE THIS NODE", "drop_calls": true}); r.status != 400 {
		t.Errorf("ending calls needs its own words: %d", r.status)
	}
	if _, err := os.Stat(filepath.Join(dir, upgradeweb.RequestFile)); err == nil {
		t.Fatal("a request was left although none was confirmed")
	}
	r := h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha, "confirm": "UPGRADE THIS NODE", "drain_wait_seconds": 300})
	if r.status != 200 || len(r.json(t)["id"].(string)) != 32 {
		t.Fatalf("apply: %d %s", r.status, r.body)
	}
	if _, err := os.Stat(filepath.Join(dir, upgradeweb.RequestFile)); err != nil {
		t.Errorf("no request for the helper: %v", err)
	}
	if r := h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha, "confirm": "UPGRADE THIS NODE"}); r.status != 409 {
		t.Errorf("a second request while one waits: %d", r.status)
	}
	for _, want := range []string{"image.install", "image.begin"} {
		if !strings.Contains(h.auditText(), want) {
			t.Errorf("%s is not in the audit log", want)
		}
	}
}

func TestTheActiveNodeOfAPairIsNotUpgradedFromTheWeb(t *testing.T) {
	h, dir := upgradeHarness(t, "active")
	tok := h.login("alice")
	sha := stageImage(t, h, tok, []byte("image"))
	r := h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha, "confirm": "UPGRADE THIS NODE"})
	if r.status != 409 || !strings.Contains(string(r.body), "active") {
		t.Errorf("%d %s", r.status, r.body)
	}
	if _, err := os.Stat(filepath.Join(dir, upgradeweb.RequestFile)); err == nil {
		t.Error("a request was left for the active node")
	}
	// a node whose role cannot be read is not upgraded either: it might be the active one
	h2 := newHarnessWith(t, func(d *Deps) {
		d.Upgrade = &upgradeweb.Stager{Dir: dir, MaxSize: 1 << 20}
		d.Role = func() (string, bool, error) { return "", true, os.ErrNotExist }
	})
	tok2 := h2.login("alice")
	if r := h2.do("POST", "/v1/upgrade/apply", tok2, map[string]any{"sha256": sha, "confirm": "UPGRADE THIS NODE"}); r.status != 409 {
		t.Errorf("an unknown role: %d %s", r.status, r.body)
	}
	// a verify changes nothing on the host: it is allowed on the active node
	if r := h.do("POST", "/v1/upgrade/verify", tok, map[string]any{"sha256": sha}); r.status != 200 {
		t.Errorf("verify on the active node: %d %s", r.status, r.body)
	}
}

// An upgrade in the middle of a change of the console would meet the files of one configuration and the document of another.
func TestNoUpgradeWhileAChangeOfTheConsoleIsNotFinished(t *testing.T) {
	dir, why := t.TempDir(), "a change made in the console waits"
	h := newHarnessWith(t, func(d *Deps) {
		d.Upgrade, d.UpgradeWaits = &upgradeweb.Stager{Dir: dir, MaxSize: 1 << 20}, func() string { return why }
	})
	tok := h.login("alice")
	sha := stageImage(t, h, tok, []byte("image"))
	ask := map[string]any{"sha256": sha, "confirm": "UPGRADE THIS NODE"}
	if r := h.do("POST", "/v1/upgrade/apply", tok, ask); r.status != 409 || r.errCode(t) != "console_change_waits" || !strings.Contains(string(r.body), why) {
		t.Errorf("%d %s", r.status, r.body)
	}
	if _, err := os.Stat(filepath.Join(dir, upgradeweb.RequestFile)); err == nil {
		t.Fatal("the helper was asked")
	}
	why = ""
	if r := h.do("POST", "/v1/upgrade/apply", tok, ask); r.status != 200 {
		t.Errorf("%d %s", r.status, r.body)
	}
}

// A forced upgrade from the web interface needs the risks accepted with their phrase, and the record says who accepted them.
func TestAForcedUpgradeFromTheWebNeedsTheRisksAccepted(t *testing.T) {
	h, dir := upgradeHarness(t, "standby")
	tok := h.login("alice")
	sha := stageImage(t, h, tok, []byte("image"))
	ask := map[string]any{"sha256": sha, "confirm": "UPGRADE THIS NODE", "force": true}
	for _, said := range []string{"", "UPGRADE THIS NODE", "hunter2"} {
		ask["confirm_force"] = said
		r := h.do("POST", "/v1/upgrade/apply", tok, ask)
		if r.status != 409 || r.errCode(t) != "force_not_accepted" || !strings.Contains(string(r.body), "911") || !strings.Contains(string(r.body), upgrade.ForcePhrase) {
			t.Fatalf("%q: %d %s", said, r.status, r.body)
		}
		if e := h.records(1)[0]; e.Detail["force_confirmed"] != "" {
			t.Fatalf("what was typed is in the record: %+v", e)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, upgradeweb.RequestFile)); err == nil {
		t.Fatal("a request was left although the risks were not accepted")
	}
	ask["confirm_force"] = upgrade.ForcePhrase
	r := h.do("POST", "/v1/upgrade/apply", tok, ask)
	if e := h.records(1)[0]; r.status != 200 || e.Detail["forced"] != "true" || e.Detail["force_confirmed"] != upgrade.ForcePhrase || e.Actor != "alice" || e.Source == "" {
		t.Fatalf("%d %s %+v", r.status, r.body, e)
	}
	b, err := os.ReadFile(filepath.Join(dir, upgradeweb.RequestFile)) //nolint:gosec // a test
	if err != nil || !strings.Contains(string(b), upgrade.ForcePhrase) || !strings.Contains(string(b), `"force_by":"alice"`) || !strings.Contains(string(b), `"force_from":`) {
		t.Fatalf("%v %s", err, b)
	}
}

func TestAnUpgradeFromTheWebIsNotForcedUnlessAsked(t *testing.T) {
	h, dir := upgradeHarness(t, "standby")
	tok := h.login("alice")
	sha := stageImage(t, h, tok, []byte("image"))
	if r := h.do("POST", "/v1/upgrade/apply", tok, map[string]any{"sha256": sha, "confirm": "UPGRADE THIS NODE", "confirm_force": upgrade.ForcePhrase}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	b, err := os.ReadFile(filepath.Join(dir, upgradeweb.RequestFile)) //nolint:gosec // a test
	if err != nil || strings.Contains(string(b), "force") {
		t.Fatalf("%v %s", err, b)
	}
}
