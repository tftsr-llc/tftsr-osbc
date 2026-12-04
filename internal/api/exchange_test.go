// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
)

var fixedTime = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// commitRunning puts testCfg(port) in place as the running configuration.
func (h *harness) commitRunning(admin string, port int) {
	h.t.Helper()
	if r := h.putCandidate(admin, h.candRev(admin), port); r.status != 200 {
		h.t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: h.candRev(admin)}); r.status != 200 {
		h.t.Fatalf("%d %s", r.status, r.body)
	}
}

func (h *harness) candRev(tok string) int {
	h.t.Helper()
	r := h.do("GET", "/v1/config/candidate", tok, nil)
	return int(r.json(h.t)["revision"].(float64))
}

// docOf is an export document of testCfg(port), as a client would hold it.
func docOf(t *testing.T, port int, sections ...string) json.RawMessage {
	t.Helper()
	b, err := configdoc.Export(testCfg(port), sections, fixedTime)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestExportGivesTheRunningConfigurationAsADocument(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	viewer, admin := h.login("vera"), h.login("alice")
	if r := h.do("GET", "/v1/config/export", viewer, nil); r.status != 404 || r.errCode(t) != "no_running_config" {
		t.Errorf("before any commit: %d %s", r.status, r.body)
	}
	h.commitRunning(admin, 5060)
	r := h.do("GET", "/v1/config/export", viewer, nil) // read access is enough
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	res, err := configdoc.Import(r.body, config.Config{}, configdoc.ImportOptions{IncludeHostBound: true})
	if err != nil {
		t.Fatalf("the export does not import: %v\n%s", err, r.body)
	}
	if res.Config.Trunks[0].Port != 5060 || res.Config.Listen.Address != "192.0.2.10" {
		t.Errorf("%+v", res.Config)
	}
}

func TestExportOfChosenSectionsAndOfTheCandidate(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	r := h.do("GET", "/v1/config/export?sections=routes,trunks", op, nil)
	m := r.json(t)
	if r.status != 200 || len(m["config"].(map[string]any)) != 2 || len(m["sections"].([]any)) != 2 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.do("GET", "/v1/config/export?source=candidate", op, nil); r.status != 404 || r.errCode(t) != "no_candidate" {
		t.Errorf("no candidate: %d %s", r.status, r.body)
	}
	h.putCandidate(op, h.candRev(op), 5077)
	r = h.do("GET", "/v1/config/export?source=candidate&sections=trunks", op, nil)
	if r.status != 200 || !strings.Contains(string(r.body), `5077`) {
		t.Errorf("the candidate: %d %s", r.status, r.body)
	}
	for _, q := range []string{"source=other", "sections=nope", "sections=trunks,trunks", "sections=", "bogus=1", "source=running&source=candidate"} {
		if r := h.do("GET", "/v1/config/export?"+q, op, nil); r.status != 400 {
			t.Errorf("?%s: %d %s", q, r.status, r.body)
		}
	}
}

func TestImportDryRunShowsTheDiffAndStoresNothing(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	before := h.candRev(op)
	r := h.do("POST", "/v1/config/import", op, ImportRequest{Document: docOf(t, 5099), DryRun: true})
	m := r.json(t)
	if r.status != 200 || m["changed"] != true || m["stored"] != false || !strings.Contains(m["diff"].(string), `+      "port": 5099`) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if h.candRev(op) != before {
		t.Error("a dry run changed the candidate")
	}
	if c := h.do("GET", "/v1/config/candidate", op, nil).json(t); c["present"] != false {
		t.Errorf("a dry run stored a candidate: %v", c)
	}
	same := h.do("POST", "/v1/config/import", op, ImportRequest{Document: docOf(t, 5060), DryRun: true})
	if same.status != 200 || same.json(t)["changed"] != false {
		t.Errorf("the same configuration: %d %s", same.status, same.body)
	}
}

func TestImportLoadsTheCandidateAndTheUsualCommitFollows(t *testing.T) {
	h, _, ra := newConfigHarness(t)
	viewer, op, admin := h.login("vera"), h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	req := ImportRequest{Revision: h.candRev(op), Document: docOf(t, 5099)}
	if r := h.do("POST", "/v1/config/import", viewer, req); r.status != 403 {
		t.Errorf("a viewer imports: %d", r.status)
	}
	r := h.do("POST", "/v1/config/import", op, req)
	m := r.json(t)
	if r.status != 200 || m["stored"] != true || m["revision"] != float64(req.Revision+1) || !strings.Contains(m["diff"].(string), `5099`) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/config/import", op, req); r.status != 409 || r.errCode(t) != "conflict" {
		t.Errorf("an import on a stale revision: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/config/commit", op, CommitRequest{Revision: req.Revision + 1}); r.status != 403 {
		t.Errorf("importing is not committing: %d", r.status)
	}
	n := ra.n()
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: req.Revision + 1}); r.status != 200 || ra.n() != n+1 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if run := h.do("GET", "/v1/config", op, nil).json(t); run["config"].(map[string]any)["trunks"].([]any)[0].(map[string]any)["port"] != float64(5099) {
		t.Errorf("%v", run)
	}
}

func TestImportLeavesHostBoundSectionsAloneUnlessAsked(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	other := testCfg(5099)
	other.Listen.Address = "192.0.2.77"
	b, _ := configdoc.Export(other, nil, fixedTime)

	r := h.do("POST", "/v1/config/import", op, ImportRequest{Document: b, DryRun: true})
	m := r.json(t)
	if r.status != 200 || strings.Contains(m["diff"].(string), "192.0.2.77") || len(m["skipped"].([]any)) != 4 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	r = h.do("POST", "/v1/config/import", op, ImportRequest{Document: b, DryRun: true, IncludeHostBound: true})
	if m := r.json(t); r.status != 200 || !strings.Contains(m["diff"].(string), "192.0.2.77") || len(m["skipped"].([]any)) != 0 {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

func TestImportOfSomeSectionsMergesIntoTheStoredCandidate(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	edited := testCfg(5060)
	edited.Timers = config.Timers{RingSeconds: 90, MaxCallSeconds: 7200}
	if r := h.do("PUT", "/v1/config/candidate", op, CandidateRequest{Revision: h.candRev(op), Config: edited}); r.status != 200 {
		t.Fatal(r.body)
	}
	// the document carries the trunks only: the candidate's timers stay
	if r := h.do("POST", "/v1/config/import", op, ImportRequest{Revision: h.candRev(op), Document: docOf(t, 5123, "trunks")}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	c := h.do("GET", "/v1/config/candidate", op, nil).json(t)["config"].(map[string]any)
	if c["timers"].(map[string]any)["ring_seconds"] != float64(90) || c["trunks"].([]any)[0].(map[string]any)["port"] != float64(5123) {
		t.Errorf("%v", c)
	}
}

func TestImportRefusesAHostileDocumentAndStoresNothing(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	rev := h.candRev(op)
	good := string(docOf(t, 5099))
	cases := map[string]json.RawMessage{
		"newer version":        json.RawMessage(strings.Replace(good, `"version": 1`, `"version": 9`, 1)),
		"unknown key":          json.RawMessage(strings.Replace(good, `"format"`, `"x": 1, "format"`, 1)),
		"duplicate key":        json.RawMessage(strings.Replace(good, `"format": "osbc-config"`, `"format": "osbc-config", "format": "osbc-config"`, 1)),
		"unknown config field": json.RawMessage(strings.Replace(good, `"port": 5099`, `"port": 5099, "prot": 1`, 1)),
		"invalid config":       json.RawMessage(strings.Replace(good, `"trunk": "carrier-a"`, `"trunk": "nobody"`, 1)),
		"not an object":        json.RawMessage(`[1]`),
		"null":                 json.RawMessage(`null`),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			r := h.do("POST", "/v1/config/import", op, ImportRequest{Revision: rev, Document: doc})
			if r.status != 400 {
				t.Fatalf("%d %s", r.status, r.body)
			}
		})
	}
	if r := h.do("POST", "/v1/config/import", op, `{"revision":0,"document":{"a":1,"a":2}}`); r.status != 400 {
		t.Errorf("a key given twice in the request: %d %s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/config/import", op, ImportRequest{Revision: rev}); r.status != 400 {
		t.Errorf("no document: %d %s", r.status, r.body)
	}
	if h.candRev(op) != rev {
		t.Error("a refused import changed the candidate")
	}
	if msg := h.do("POST", "/v1/config/import", op, ImportRequest{Revision: rev, Document: cases["newer version"]}).body; !strings.Contains(string(msg), "newer") {
		t.Errorf("the refusal does not say why: %s", msg)
	}
}

func TestImportIsAuditedAndTheRecordHoldsNoDocument(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	if r := h.do("POST", "/v1/config/import", op, ImportRequest{Revision: h.candRev(op), Document: docOf(t, 5099)}); r.status != 200 {
		t.Fatal(r.body)
	}
	h.do("POST", "/v1/config/import", op, ImportRequest{Document: docOf(t, 5100), DryRun: true})
	var stored, dry bool
	for _, rec := range h.records(2) {
		if rec.Action != "config.import" || rec.Target != "candidate" || rec.Actor != "oscar" || rec.Detail["applied"] == "" || len(rec.Detail["doc"]) != 12 {
			t.Errorf("%+v", rec)
		}
		switch rec.Detail["dry_run"] {
		case "true":
			dry = true
		case "false":
			stored = rec.Detail["revision"] != ""
		}
	}
	if !stored || !dry {
		t.Errorf("want one stored import with a revision and one dry run in the audit log (stored %v, dry %v)", stored, dry)
	}
	if log := h.auditText(); strings.Contains(log, "carrier-a") || strings.Contains(log, "203.0.113.5") {
		t.Error("the audit record carries the document")
	}
}

func TestTheExchangeRoutesAreInTheOpenAPIDocument(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	r := h.do("GET", "/v1/openapi.json", "", nil)
	if r.status != 200 {
		t.Fatalf("openapi route: %d", r.status)
	}
	for _, id := range []string{"config.export", "config.import"} {
		if !strings.Contains(string(r.body), id) {
			t.Errorf("%s is not in the OpenAPI document", id)
		}
	}
}

func TestAnImportThatTakesNothingIsRefusedAndStoresNothing(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	rev := h.candRev(op)
	b, _ := configdoc.Export(testCfg(5099), []string{"listen", "rtpengine"}, fixedTime)
	r := h.do("POST", "/v1/config/import", op, ImportRequest{Revision: rev, Document: b})
	if r.status != 400 || !strings.Contains(string(r.body), "host-bound") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if h.candRev(op) != rev {
		t.Error("an import that took nothing wrote a candidate")
	}
}

func TestAnImportBuildsOnTheConfigurationThatRunsWhenItIsStored(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	rev := h.candRev(op)
	// somebody else changes what runs (here: the timers) after this user read the revision
	edited := testCfg(5060)
	edited.Timers = config.Timers{RingSeconds: 90, MaxCallSeconds: 7200}
	if r := h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Revision: rev, Config: edited}); r.status != 200 {
		t.Fatal(r.body)
	}
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: rev + 1}); r.status != 200 {
		t.Fatal(r.body)
	}
	r := h.do("POST", "/v1/config/import", op, ImportRequest{Revision: h.candRev(op), Document: docOf(t, 5123, "trunks")})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	c := h.do("GET", "/v1/config/candidate", op, nil).json(t)["config"].(map[string]any)
	if c["timers"].(map[string]any)["ring_seconds"] != float64(90) || c["trunks"].([]any)[0].(map[string]any)["port"] != float64(5123) {
		t.Errorf("the import was built on an old base: %v", c)
	}
	if strings.Contains(r.json(t)["diff"].(string), "ring_seconds") {
		t.Error("the diff against the running configuration shows a change nobody asked for")
	}
}

func TestAnImportSaysWhichSectionsItEmpties(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	r := h.do("POST", "/v1/config/import", op, ImportRequest{Document: docOf(t, 5060, "trunks", "routes", "tls_contexts", "emergency"), DryRun: true})
	if r.status != 200 || len(r.json(t)["cleared"].([]any)) != 0 {
		t.Fatalf("nothing is emptied by a document equal to what runs: %d %s", r.status, r.body)
	}
	empty := testCfg(5060)
	empty.Trunks, empty.Routes = nil, nil
	b, _ := configdoc.Export(empty, []string{"routes"}, fixedTime)
	r = h.do("POST", "/v1/config/import", op, ImportRequest{Document: b, DryRun: true})
	if got := r.json(t)["cleared"]; r.status != 200 || len(got.([]any)) != 1 || got.([]any)[0] != "routes" {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

func TestTheImportBodyLimitMatchesTheDocumentLimit(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	op, admin := h.login("oscar"), h.login("alice")
	h.commitRunning(admin, 5060)
	doc := string(docOf(t, 5099))
	wrap := func(pad int) string {
		return `{"revision":0,"dry_run":true,"document":` + doc + strings.Repeat(" ", pad) + `}`
	}
	// a valid document of 1.5 MiB (white space) is taken: the old 1 MiB body limit would have refused it
	if r := h.do("POST", "/v1/config/import", op, wrap(3<<19)); r.status != 200 {
		t.Fatalf("%d %.200s", r.status, r.body)
	}
	if r := h.do("POST", "/v1/config/import", op, wrap(configdoc.MaxBytes+8192)); r.status != 413 {
		t.Errorf("%d %.200s", r.status, r.body)
	}
	// other routes keep their limit
	if r := h.do("PUT", "/v1/config/candidate", op, `{"revision":0,"config":`+string(mustJSON(testCfg(5060)))+strings.Repeat(" ", 3<<19)+`}`); r.status != 413 {
		t.Errorf("the candidate route's limit changed: %d", r.status)
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestAnExportIsAnAuditRecord(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	viewer, admin := h.login("vera"), h.login("alice")
	h.commitRunning(admin, 5060)
	if r := h.do("GET", "/v1/config/export?sections=trunks,routes", viewer, nil); r.status != 200 {
		t.Fatal(r.body)
	}
	rec := h.records(1)[0]
	if rec.Action != "config.export" || rec.Actor != "vera" || rec.Detail["source"] != "running" || rec.Detail["sections"] != "trunks,routes" {
		t.Errorf("%+v", rec)
	}
	if strings.Contains(h.auditText(), "carrier-a") {
		t.Error("the record carries the configuration")
	}
}

func TestExportsDoNotUseUpTheBudgetOfTheOtherAuditedReads(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	h.commitRunning(admin, 5060)
	viewers := []string{h.login("vera"), h.login("oscar"), h.login("alice")}
	for i := 0; i < 400; i++ { // far over what one actor, and all of them together, may have recorded in a minute
		if r := h.do("GET", "/v1/config/export", viewers[i%len(viewers)], nil); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	if r := h.do("GET", "/v1/users", admin, nil); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	rec := h.records(1)[0]
	if rec.Actor != "alice" || !strings.HasPrefix(rec.Action, "users") {
		t.Errorf("the administrator's own audited read was left out because exports used up the budget: %+v", rec)
	}
}
