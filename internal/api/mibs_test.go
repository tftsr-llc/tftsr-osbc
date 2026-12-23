// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/mib"
	"github.com/tftsr-llc/tftsr-osbc/internal/pen"
)

func TestTheMIBsAreListedAndDownloaded(t *testing.T) {
	h := newHarness(t)
	tok := h.login("vera")
	r := h.do("GET", "/v1/mibs", tok, nil)
	var l MIBsResponse
	if err := json.Unmarshal(r.body, &l); err != nil || r.status != 200 || len(l.MIBs) != len(mib.Modules()) {
		t.Fatalf("%d %s %v", r.status, r.body, err)
	}
	for _, m := range l.MIBs {
		if m.Enterprise != pen.OID || m.File != m.Name+".txt" || m.Title == "" || m.Registered != pen.Registered() {
			t.Errorf("%+v", m)
		}
		r := h.do("GET", "/v1/mibs/"+m.Name, tok, nil)
		want, _ := mib.Text(m.Name, "")
		if r.status != 200 || string(r.body) != want {
			t.Errorf("%s: %d %.80s", m.Name, r.status, r.body)
		}
		if ct, cd := r.header.Get("Content-Type"), r.header.Get("Content-Disposition"); !strings.HasPrefix(ct, "text/plain") || !strings.Contains(cd, m.File) {
			t.Errorf("%q %q", ct, cd)
		}
	}
	if r := h.do("GET", "/v1/mibs/IF-MIB", tok, nil); r.status != 404 {
		t.Errorf("a module that is not ours: %d", r.status)
	}
	if r := h.do("GET", "/v1/mibs", "", nil); r.status != 401 {
		t.Errorf("without a login: %d", r.status)
	}
}

// A channel with a root of its own sends its notifications under that root: the module for it has that root too.
func TestTheMIBOfAChannelHasTheRootOfTheChannel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alarms.json")
	if err := os.WriteFile(path, []byte(`{"channels":[{"name":"nms","type":"snmpv3","enterprise":"1.3.6.1.4.1.9999.5"},{"name":"plain","type":"snmpv3"},{"name":"odd","type":"snmpv3","enterprise":"1.3.6.1.2.1"},{"name":"log","type":"syslog"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) { d.ChannelsFile = path })
	tok := h.login("vera")
	get := func(ch string) resp { return h.do("GET", "/v1/mibs/"+mib.Alarm+"?channel="+ch, tok, nil) }
	if r := get("nms"); r.status != 200 || !strings.Contains(string(r.body), "{ enterprises 9999 5 }") {
		t.Errorf("%d %.80s", r.status, r.body)
	}
	if r := get("plain"); r.status != 200 || !strings.Contains(string(r.body), "{ enterprises "+pen.Number+" }") {
		t.Errorf("%d %.80s", r.status, r.body)
	}
	for ch, want := range map[string]int{"none": 404, "log": 404, "odd": 422} {
		if r := get(ch); r.status != want {
			t.Errorf("%s: %d, want %d", ch, r.status, want)
		}
	}
	if r := h.do("GET", "/v1/mibs/"+mib.Alarm+"?enterprise=1", tok, nil); r.status != 400 {
		t.Errorf("a query that is not known: %d", r.status)
	}
}
