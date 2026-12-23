// SPDX-License-Identifier: AGPL-3.0-only

package dashboards

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

var wantUIDs = []string{"osbc-overview", "osbc-calls", "osbc-signalling", "osbc-alarms", "osbc-ha"}

func TestTheShippedDashboardsAreTheFiveInOrder(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != len(wantUIDs) {
		t.Fatalf("%d dashboards", len(list))
	}
	for i, d := range list {
		if d.UID != wantUIDs[i] || d.Title == "" || d.Description == "" || len(d.Tags) == 0 {
			t.Errorf("%d: %+v", i, d)
		}
	}
}

func TestEveryDashboardIsAGrafanaDashboardWithAFixedUIDAndADatasourceInput(t *testing.T) {
	uidRe := regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	seen := map[string]bool{}
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	for _, info := range list {
		raw, ok := Get(info.UID)
		if !ok {
			t.Fatalf("%s is listed but cannot be had", info.UID)
		}
		if len(raw) > 256<<10 {
			t.Errorf("%s: %d bytes", info.UID, len(raw))
		}
		var d struct {
			ID            *int     `json:"id"`
			UID           string   `json:"uid"`
			Title         string   `json:"title"`
			Tags          []string `json:"tags"`
			SchemaVersion int      `json:"schemaVersion"`
			Inputs        []struct {
				Name     string `json:"name"`
				Type     string `json:"type"`
				PluginID string `json:"pluginId"`
			} `json:"__inputs"`
			Templating struct {
				List []struct {
					Name       string         `json:"name"`
					Datasource map[string]any `json:"datasource"`
					Query      any            `json:"query"`
				} `json:"list"`
			} `json:"templating"`
			Panels []struct {
				ID         int            `json:"id"`
				Type       string         `json:"type"`
				Title      string         `json:"title"`
				Datasource map[string]any `json:"datasource"`
				GridPos    struct{ X, Y, W, H int }
				Targets    []struct {
					Expr       string         `json:"expr"`
					Datasource map[string]any `json:"datasource"`
				} `json:"targets"`
			} `json:"panels"`
		}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("%s: %v", info.UID, err)
		}
		if d.ID != nil {
			t.Errorf("%s: a dashboard that is imported has no id of its own", info.UID)
		}
		if d.UID != info.UID || !uidRe.MatchString(d.UID) || seen[d.UID] {
			t.Errorf("%s: uid %q (seen: %v)", info.UID, d.UID, seen[d.UID])
		}
		seen[d.UID] = true
		if d.Title == "" || d.SchemaVersion < 36 || !contains(d.Tags, "osbc") {
			t.Errorf("%s: title %q, schema %d, tags %v", info.UID, d.Title, d.SchemaVersion, d.Tags)
		}
		if len(d.Inputs) != 1 || d.Inputs[0].Name != "DS_PROMETHEUS" || d.Inputs[0].Type != "datasource" || d.Inputs[0].PluginID != "prometheus" {
			t.Errorf("%s: inputs %+v", info.UID, d.Inputs)
		}
		isDS := func(m map[string]any) bool { return m["uid"] == "${DS_PROMETHEUS}" && m["type"] == "prometheus" }
		for _, v := range d.Templating.List {
			if !isDS(v.Datasource) {
				t.Errorf("%s: variable %s has datasource %v", info.UID, v.Name, v.Datasource)
			}
		}
		if len(d.Panels) < 5 {
			t.Errorf("%s: %d panels", info.UID, len(d.Panels))
		}
		ids := map[int]bool{}
		for _, p := range d.Panels {
			if p.ID == 0 || ids[p.ID] || p.Title == "" || p.Type == "" {
				t.Errorf("%s: panel %+v", info.UID, p)
			}
			ids[p.ID] = true
			if p.GridPos.W < 1 || p.GridPos.X < 0 || p.GridPos.X+p.GridPos.W > 24 || p.GridPos.H < 1 {
				t.Errorf("%s: panel %q grid %+v", info.UID, p.Title, p.GridPos)
			}
			if !isDS(p.Datasource) {
				t.Errorf("%s: panel %q has datasource %v", info.UID, p.Title, p.Datasource)
			}
			if len(p.Targets) == 0 {
				t.Errorf("%s: panel %q has no query", info.UID, p.Title)
			}
			for _, tg := range p.Targets {
				if strings.TrimSpace(tg.Expr) == "" || !isDS(tg.Datasource) {
					t.Errorf("%s: panel %q target %+v", info.UID, p.Title, tg)
				}
			}
		}
	}
}

// The dashboards are data: no link, no script and no address of anyone's server is in them.
func TestNoDashboardCarriesALinkOrAScript(t *testing.T) {
	list, _ := List()
	for _, info := range list {
		raw, _ := Get(info.UID)
		low := strings.ToLower(string(raw))
		for _, bad := range []string{"http://", "https://", "javascript:", "<script", "<iframe", "onerror", "\"links\": [{"} {
			if strings.Contains(low, bad) {
				t.Errorf("%s contains %q", info.UID, bad)
			}
		}
	}
}

func TestOnlyAShippedDashboardCanBeHad(t *testing.T) {
	for _, uid := range []string{"", "nothing", "../dashboards.go", "osbc-overview.json", "OSBC-OVERVIEW", "osbc-overview/", "files/osbc-overview", "osbc-overview\x00", `osbc-overview\`} {
		if raw, ok := Get(uid); ok || raw != nil {
			t.Errorf("%q was given", uid)
		}
	}
}

func TestTheBytesOfADashboardAreACopy(t *testing.T) {
	a, _ := Get("osbc-overview")
	a[0] = 'X'
	b, _ := Get("osbc-overview")
	if b[0] == 'X' {
		t.Error("a caller changed the shipped dashboard")
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// A file in the folder that is not listed would ship and never be offered: the folder and the list are the same set.
func TestEveryFileOfTheFolderIsListed(t *testing.T) {
	entries, err := files.ReadDir("files")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(wantUIDs) {
		t.Errorf("%d files, %d dashboards", len(entries), len(wantUIDs))
	}
	for _, e := range entries {
		uid := strings.TrimSuffix(e.Name(), ".json")
		if !contains(wantUIDs, uid) || !strings.HasSuffix(e.Name(), ".json") {
			t.Errorf("%s is not a listed dashboard", e.Name())
		}
	}
}

// The standby of a pair holds a copy of every call of the active node: a sum over the nodes must leave it out, or every call counts twice. With only the standby
// chosen (or answering) there is nothing left, and its copies are the number to show.
func TestASumOfTheCallsUpLeavesOutTheStandby(t *testing.T) {
	const want = `sum(osbc_calls_up{instance=~\"$instance\"} unless on (job, instance) (osbc_ha_active == 0)) or sum(osbc_calls_up{instance=~\"$instance\"})`
	found := 0
	for _, uid := range wantUIDs {
		raw, _ := Get(uid)
		n := strings.Count(string(raw), "sum(osbc_calls_up{instance=~\\\"$instance\\\"} unless")
		found += n
		if good := strings.Count(string(raw), want); good != n {
			t.Errorf("%s: %d of %d sums count the calls of a pair twice", uid, n-good, n)
		}
	}
	if found != 4 {
		t.Errorf("%d sums of the calls up, 4 expected", found)
	}
}
