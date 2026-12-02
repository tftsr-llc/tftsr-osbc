// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type otlpSrv struct {
	mu    sync.Mutex
	paths []string
	auth  []string
	ctype []string
	body  [][]byte
	code  int
}

func (s *otlpSrv) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paths, s.auth, s.ctype, s.body = append(s.paths, r.URL.Path), append(s.auth, r.Header.Get("Authorization")), append(s.ctype, r.Header.Get("Content-Type")), append(s.body, b)
	if s.code != 0 {
		w.WriteHeader(s.code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

func attr(m map[string]any, key string) map[string]any {
	for _, a := range m["attributes"].([]any) {
		am := a.(map[string]any)
		if am["key"] == key {
			return am["value"].(map[string]any)
		}
	}
	return nil
}

func TestAnAlarmEventIsAnOTLPLogRecord(t *testing.T) {
	s := &otlpSrv{}
	srv := httptest.NewTLSServer(s)
	defer srv.Close()
	dir := t.TempDir()
	o, err := NewOTLP(OTLPConfig{URL: srv.URL + "/otlp", CAFile: writePEM(t, dir, "ca.pem", srv), BearerFile: writeFile(t, dir, "tok", "otlp-tok\n"), Hostname: "sbc1", Version: "1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Send(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if s.paths[0] != "/otlp/v1/logs" || s.auth[0] != "Bearer otlp-tok" || s.ctype[0] != "application/json" {
		t.Fatalf("%v %v %v", s.paths, s.auth, s.ctype)
	}
	var doc map[string]any
	first := s.body[0]
	s.mu.Unlock()
	if err := json.Unmarshal(first, &doc); err != nil {
		t.Fatal(err)
	}
	rl := doc["resourceLogs"].([]any)[0].(map[string]any)
	if attr(rl["resource"].(map[string]any), "service.name")["stringValue"] != "osbc" || attr(rl["resource"].(map[string]any), "host.name")["stringValue"] != "sbc1" ||
		attr(rl["resource"].(map[string]any), "service.version")["stringValue"] != "1.2.3" {
		t.Errorf("resource %v", rl["resource"])
	}
	rec := rl["scopeLogs"].([]any)[0].(map[string]any)["logRecords"].([]any)[0].(map[string]any)
	// 64-bit numbers are strings in the JSON encoding of OTLP
	if _, ok := rec["timeUnixNano"].(string); !ok || rec["severityNumber"] != float64(21) || rec["severityText"] != "FATAL" {
		t.Errorf("record %v", rec)
	}
	if !strings.Contains(rec["body"].(map[string]any)["stringValue"].(string), "The license has expired") {
		t.Errorf("body %v", rec["body"])
	}
	if attr(rec, "alarm.id")["stringValue"] != "license.grace" || attr(rec, "alarm.state")["stringValue"] != "raised" || attr(rec, "alarm.seq")["intValue"] != "7" || attr(rec, "event.seq")["intValue"] == "" ||
		attr(rec, "event.name")["stringValue"] != "osbc.alarm.raised" {
		t.Errorf("attributes %v", rec["attributes"])
	}
	// a cleared alarm is information, whatever its severity was
	ev := sampleEvent()
	ev.Kind = "cleared"
	if err := o.Send(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	var doc2 map[string]any
	s.mu.Lock()
	second := s.body[1]
	s.mu.Unlock()
	_ = json.Unmarshal(second, &doc2)
	rec2 := doc2["resourceLogs"].([]any)[0].(map[string]any)["scopeLogs"].([]any)[0].(map[string]any)["logRecords"].([]any)[0].(map[string]any)
	if rec2["severityNumber"] != float64(9) || rec2["severityText"] != "INFO" {
		t.Errorf("cleared: %v", rec2)
	}
}

func TestOTLPSeverityMapping(t *testing.T) {
	for sev, want := range map[Severity]int{Critical: 21, Major: 17, Minor: 14, Warning: 13, Info: 9} {
		if n, _ := otlpSeverity(sev, "raised"); n != want {
			t.Errorf("%s: %d, want %d", sev, n, want)
		}
	}
}

func TestOTLPRefusesWhatCouldWeakenItAndKnowsRefusals(t *testing.T) {
	dir := t.TempDir()
	for name, cfg := range map[string]OTLPConfig{
		"plain http":     {URL: "http://otel.example.com"},
		"credentials":    {URL: "https://u:" + "p@otel.example.com"},
		"a query":        {URL: "https://otel.example.com/?x=1"},
		"a fragment":     {URL: "https://otel.example.com/#x"},
		"a bad token":    {URL: "https://otel.example.com", BearerFile: writeFile(t, dir, "bad", "a b")},
		"a path of dots": {URL: "https://otel.example.com/../x"},
	} {
		if _, err := NewOTLP(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	s := &otlpSrv{code: 422}
	srv := httptest.NewTLSServer(s)
	defer srv.Close()
	o, err := NewOTLP(OTLPConfig{URL: srv.URL, CAFile: writePEM(t, dir, "ca.pem", srv)})
	if err != nil {
		t.Fatal(err)
	}
	var rj *Rejected
	if err := o.Send(context.Background(), sampleEvent()); !errorsAs(err, &rj) || rj.Status != 422 {
		t.Errorf("a 422: %v", err)
	}
	s.mu.Lock()
	s.code = 503
	s.mu.Unlock()
	if err := o.Send(context.Background(), sampleEvent()); err == nil || errorsAs(err, &rj) {
		t.Errorf("a 503: %v", err)
	}
	if err := o.WriteMetrics(context.Background(), []byte(`{"resourceMetrics":[]}`)); err == nil {
		t.Error("a 503 on the metrics was taken for a write")
	}
	s.mu.Lock()
	last := s.paths[len(s.paths)-1]
	s.mu.Unlock()
	if last != "/v1/metrics" {
		t.Errorf("metrics went to %q", last)
	}
}

// An IPv6 address with a zone is a valid host of a URL when its percent sign is escaped; the base made from it must be a URL a request can be
// made to, and one that cannot be is refused when the channel is built, not when the first event is sent.
func TestAnIPv6ZoneInTheURLIsKeptEscaped(t *testing.T) {
	o, err := NewOTLP(OTLPConfig{URL: "https://[fe80::1%25en0]:4318/p/"})
	if err != nil {
		t.Fatal(err)
	}
	if o.base != "https://[fe80::1%25en0]:4318/p" {
		t.Errorf("base %q", o.base)
	}
	if _, err := http.NewRequestWithContext(context.Background(), "POST", o.base+"/v1/logs", nil); err != nil {
		t.Errorf("a request cannot be made to it: %v", err)
	}
	in, err := NewInflux(InfluxConfig{URL: "https://[fe80::1%25en0]:8086", Org: "o", Bucket: "b", TokenFile: writeFile(t, t.TempDir(), "tok", "t")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := http.NewRequestWithContext(context.Background(), "POST", in.writeURL, nil); err != nil {
		t.Errorf("a request cannot be made to InfluxDB: %v", err)
	}
}
