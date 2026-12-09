// SPDX-License-Identifier: AGPL-3.0-only

package logfwd

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func jline(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func baseLine(t *testing.T, over map[string]any) []byte {
	t.Helper()
	m := map[string]any{
		"__CURSOR": "s=abc;i=1;b=boot1;m=1;t=1;x=1", "__REALTIME_TIMESTAMP": "1765000000123456", "PRIORITY": "4", "MESSAGE": "hello",
		"_SYSTEMD_UNIT": "kamailio.service", "SYSLOG_IDENTIFIER": "kamailio", "_PID": "812", "_HOSTNAME": "sbc1", "_TRANSPORT": "stdout", "_BOOT_ID": "boot1",
	}
	for k, v := range over {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return jline(t, m)
}

type otlpDoc struct {
	ResourceLogs []struct {
		Resource  struct{ Attributes []kv } `json:"resource"`
		ScopeLogs []struct {
			Scope      struct{ Name string } `json:"scope"`
			LogRecords []map[string]any      `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

type kv struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func recAttr(rec map[string]any, key string) map[string]any {
	for _, a := range rec["attributes"].([]any) {
		m := a.(map[string]any)
		if m["key"] == key {
			return m["value"].(map[string]any)
		}
	}
	return nil
}

func records(t *testing.T, b []byte) (otlpDoc, []map[string]any) {
	t.Helper()
	var d otlpDoc
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, b)
	}
	if len(d.ResourceLogs) != 1 || len(d.ResourceLogs[0].ScopeLogs) != 1 {
		t.Fatalf("shape: %s", b)
	}
	return d, d.ResourceLogs[0].ScopeLogs[0].LogRecords
}

func TestAJournalEntryBecomesAnOTLPLogRecord(t *testing.T) {
	e, err := parseEntry(baseLine(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if e.Cursor != "s=abc;i=1;b=boot1;m=1;t=1;x=1" {
		t.Errorf("cursor %q", e.Cursor)
	}
	now := time.Unix(1765000100, 0)
	b, err := buildRequest("sbc1", "1.2.3", []entry{e}, now)
	if err != nil {
		t.Fatal(err)
	}
	d, recs := records(t, b)
	if d.ResourceLogs[0].ScopeLogs[0].Scope.Name != "osbc.logfwd" {
		t.Errorf("scope %v", d.ResourceLogs[0].ScopeLogs[0].Scope)
	}
	res := map[string]string{}
	for _, a := range d.ResourceLogs[0].Resource.Attributes {
		res[a.Key], _ = a.Value["stringValue"].(string)
	}
	if res["service.name"] != "osbc" || res["host.name"] != "sbc1" || res["service.version"] != "1.2.3" {
		t.Errorf("resource %v", res)
	}
	r := recs[0]
	// the time of the entry (microseconds), as nanoseconds in a string: 64-bit numbers are strings in the JSON encoding of OTLP
	if r["timeUnixNano"] != "1765000000123456000" || r["observedTimeUnixNano"] != "1765000100000000000" {
		t.Errorf("times %v %v", r["timeUnixNano"], r["observedTimeUnixNano"])
	}
	if r["severityNumber"] != float64(13) || r["severityText"] != "WARN" {
		t.Errorf("severity %v %v", r["severityNumber"], r["severityText"])
	}
	if r["body"].(map[string]any)["stringValue"] != "hello" {
		t.Errorf("body %v", r["body"])
	}
	for k, want := range map[string]string{"systemd.unit": "kamailio.service", "syslog.identifier": "kamailio", "journal.transport": "stdout", "journal.boot_id": "boot1", "journal.hostname": "sbc1"} {
		if recAttr(r, k)["stringValue"] != want {
			t.Errorf("%s = %v", k, recAttr(r, k))
		}
	}
	if recAttr(r, "process.pid")["intValue"] != "812" {
		t.Errorf("pid %v", recAttr(r, "process.pid"))
	}
	if strings.Contains(string(b), "s=abc") {
		t.Error("the journal cursor must not be shipped")
	}
}

func TestPriorityMapsToOTLPSeverity(t *testing.T) {
	want := map[string][2]any{"0": {21, "FATAL"}, "1": {21, "FATAL"}, "2": {18, "ERROR2"}, "3": {17, "ERROR"}, "4": {13, "WARN"}, "5": {10, "INFO2"}, "6": {9, "INFO"}, "7": {5, "DEBUG"}}
	for p, w := range want {
		e, err := parseEntry(baseLine(t, map[string]any{"PRIORITY": p}))
		if err != nil {
			t.Fatal(err)
		}
		if e.Priority != int(p[0]-'0') {
			t.Errorf("priority %s parsed as %d", p, e.Priority)
		}
		_, recs := records(t, mustBuild(t, e))
		if recs[0]["severityNumber"] != float64(w[0].(int)) || recs[0]["severityText"] != w[1] {
			t.Errorf("priority %s: %v %v", p, recs[0]["severityNumber"], recs[0]["severityText"])
		}
	}
	// no priority, or nonsense: information
	for _, p := range []any{nil, "x", "9", "-1"} {
		e, err := parseEntry(baseLine(t, map[string]any{"PRIORITY": p}))
		if err != nil {
			t.Fatal(err)
		}
		if e.Priority != 6 {
			t.Errorf("priority %v parsed as %d", p, e.Priority)
		}
	}
}

func mustBuild(t *testing.T, es ...entry) []byte {
	t.Helper()
	b, err := buildRequest("h", "", es, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestABinaryMessageIsAByteArrayInTheJournalAndATextHere(t *testing.T) {
	// journalctl gives a message that is not UTF-8 as an array of byte values
	e, err := parseEntry(baseLine(t, map[string]any{"MESSAGE": []int{104, 105, 0xff, 33}}))
	if err != nil {
		t.Fatal(err)
	}
	_, recs := records(t, mustBuild(t, e))
	body := recs[0]["body"].(map[string]any)["stringValue"].(string)
	if !utf8.ValidString(body) || !strings.HasPrefix(body, "hi") || !strings.HasSuffix(body, "!") {
		t.Errorf("body %q", body)
	}
	// a field too large for journalctl is null; no message is an empty body
	for _, m := range []any{nil, "x"} {
		over := map[string]any{"MESSAGE": m}
		if m == "x" {
			over["MESSAGE"] = nil
		}
		e, err := parseEntry(baseLine(t, over))
		if err != nil {
			t.Fatal(err)
		}
		_, recs := records(t, mustBuild(t, e))
		if recs[0]["body"].(map[string]any)["stringValue"] != "" {
			t.Errorf("body %v", recs[0]["body"])
		}
	}
	// a field given twice is an array of strings: the first
	e, err = parseEntry(baseLine(t, map[string]any{"_SYSTEMD_UNIT": []string{"a.service", "b.service"}}))
	if err != nil {
		t.Fatal(err)
	}
	_, recs = records(t, mustBuild(t, e))
	if recAttr(recs[0], "systemd.unit")["stringValue"] != "a.service" {
		t.Errorf("unit %v", recAttr(recs[0], "systemd.unit"))
	}
}

func TestAHugeMessageIsCutWithAMarker(t *testing.T) {
	e, err := parseEntry(baseLine(t, map[string]any{"MESSAGE": strings.Repeat("é", 100000)}))
	if err != nil {
		t.Fatal(err)
	}
	_, recs := records(t, mustBuild(t, e))
	body := recs[0]["body"].(map[string]any)["stringValue"].(string)
	if !utf8.ValidString(body) || len(body) > MaxMessage+64 || !strings.HasSuffix(body, "[truncated]") {
		t.Errorf("len %d, suffix %q", len(body), body[len(body)-20:])
	}
	if recAttr(recs[0], "log.truncated")["boolValue"] != true {
		t.Errorf("truncated %v", recAttr(recs[0], "log.truncated"))
	}
	// one that fits is left alone and not marked
	e, _ = parseEntry(baseLine(t, nil))
	_, recs = records(t, mustBuild(t, e))
	if recAttr(recs[0], "log.truncated") != nil {
		t.Error("marked as truncated")
	}
}

func TestNewlinesAndQuotesInFieldsCannotBreakTheRequest(t *testing.T) {
	msg := "line1\nline2\r\n\"quoted\" \\ \u0000   </script>"
	e, err := parseEntry(baseLine(t, map[string]any{"MESSAGE": msg, "SYSLOG_IDENTIFIER": "a\nb\"c"}))
	if err != nil {
		t.Fatal(err)
	}
	b := mustBuild(t, e)
	_, recs := records(t, b)
	if got := recs[0]["body"].(map[string]any)["stringValue"]; got != msg {
		t.Errorf("body %q", got)
	}
	if recAttr(recs[0], "syslog.identifier")["stringValue"] != "a\nb\"c" {
		t.Errorf("identifier %v", recAttr(recs[0], "syslog.identifier"))
	}
}

func TestALongAttributeIsCut(t *testing.T) {
	e, err := parseEntry(baseLine(t, map[string]any{"SYSLOG_IDENTIFIER": strings.Repeat("x", 5000)}))
	if err != nil {
		t.Fatal(err)
	}
	_, recs := records(t, mustBuild(t, e))
	if n := len(recAttr(recs[0], "syslog.identifier")["stringValue"].(string)); n > MaxAttribute {
		t.Errorf("attribute of %d bytes", n)
	}
}

// A batch is bounded by what is posted: a control character is six bytes in JSON, and the fields journald sets itself travel with the record.
func TestTheSizeOfAnEntryIsTheSizeOfItsRecord(t *testing.T) {
	line := baseLine(t, map[string]any{"MESSAGE": strings.Repeat("\x00", 1000), "_COMM": "sshd", "_EXE": "/usr/sbin/sshd", "_UID": "0", "_GID": "0"})
	e, err := parseEntry(line)
	if err != nil {
		t.Fatal(err)
	}
	if e.Size < 6000 {
		t.Errorf("size %d for a record of 1000 escaped bytes", e.Size)
	}
	_, recs := records(t, mustBuild(t, e))
	if recAttr(recs[0], "process.executable.name")["stringValue"] != "sshd" || recAttr(recs[0], "journal.uid")["stringValue"] != "0" || recAttr(recs[0], "process.executable.path")["stringValue"] != "/usr/sbin/sshd" {
		t.Errorf("attributes %v", recs[0]["attributes"])
	}
}

func TestALineThatIsNotAnEntryIsRefused(t *testing.T) {
	for _, l := range []string{``, `not json`, `[]`, `{"MESSAGE":"x"}`, `{"__CURSOR":"bad cursor!","__REALTIME_TIMESTAMP":"1"}`, `{"__CURSOR":"s=a","__REALTIME_TIMESTAMP":"abc"}`,
		`{"__CURSOR":"s=a;i=1","__REALTIME_TIMESTAMP":"99999999999999999999"}`} {
		if _, err := parseEntry([]byte(l)); err == nil {
			t.Errorf("%q accepted", l)
		}
	}
}
