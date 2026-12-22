// SPDX-License-Identifier: AGPL-3.0-only

// Package dashboards holds the prebuilt Grafana dashboards of the SBC. They are built into the program and served read-only: the operator downloads one and
// imports it into the Grafana that scrapes the SBC's metrics (GET /v1/metrics). Each is a Grafana dashboard document with a fixed uid, an input for the
// Prometheus data source (DS_PROMETHEUS), and queries for the metrics the SBC exports and no others (a test in internal/api keeps it so).
package dashboards

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sync"
)

//go:embed files/*.json
var files embed.FS

// order is the order the dashboards are listed in. A dashboard that is in the folder and not here is a mistake the tests catch.
var order = []string{"osbc-overview", "osbc-calls", "osbc-signalling", "osbc-alarms", "osbc-ha"}

var uidRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// Info describes a dashboard for a list: what an operator picks from.
type Info struct {
	UID         string   `json:"uid"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

type loaded struct {
	list []Info
	raw  map[string][]byte
	err  error
}

var (
	once sync.Once
	data loaded
)

func load() loaded {
	once.Do(func() {
		data.raw = map[string][]byte{}
		for _, uid := range order {
			b, err := files.ReadFile("files/" + uid + ".json")
			if err != nil {
				data.err = fmt.Errorf("dashboards: %w", err)
				return
			}
			var d struct {
				UID         string   `json:"uid"`
				Title       string   `json:"title"`
				Description string   `json:"description"`
				Tags        []string `json:"tags"`
			}
			if err := json.Unmarshal(b, &d); err != nil {
				data.err = fmt.Errorf("dashboards: %s: %w", uid, err)
				return
			}
			if d.UID != uid || !uidRe.MatchString(uid) || d.Title == "" {
				data.err = fmt.Errorf("dashboards: %s has uid %q and title %q", uid, d.UID, d.Title)
				return
			}
			data.raw[uid] = b
			data.list = append(data.list, Info{UID: uid, Title: d.Title, Description: d.Description, Tags: append([]string{}, d.Tags...)})
		}
	})
	return data
}

// List is the shipped dashboards, in order. An error says a built-in file is not what it should be (a test keeps that from shipping).
func List() ([]Info, error) {
	d := load()
	if d.err != nil {
		return nil, d.err
	}
	return append([]Info(nil), d.list...), nil
}

// Get is the document of the dashboard with this uid, as a copy that the caller may keep. Only a shipped uid gives one: it is never used as a path.
func Get(uid string) ([]byte, bool) {
	d := load()
	b, ok := d.raw[uid]
	if d.err != nil || !ok || !uidRe.MatchString(uid) {
		return nil, false
	}
	return append([]byte(nil), b...), true
}
