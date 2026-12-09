// SPDX-License-Identifier: AGPL-3.0-only

package logfwd

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The bounds of what is read and shipped.
const (
	// MaxMessage is the most of a message that is shipped; the rest is cut and the record says so (log.truncated).
	MaxMessage = 64 << 10
	// MaxAttribute is the most of any other field that is shipped.
	MaxAttribute = 1024
	// MaxLine is the longest line of journalctl that is read; a longer entry is dropped (and counted).
	MaxLine = 4 << 20
	// truncMarker ends a message that was cut.
	truncMarker = " [truncated]"
)

// cursorRe is what a journal cursor is made of ("s=...;i=...;b=...;m=...;t=...;x=..."): nothing that could be taken for an option or a space.
var cursorRe = regexp.MustCompile(`^[A-Za-z0-9=;]{1,512}$`)

// entry is one journal entry as an OTLP log record, with what the shipper needs to keep: its cursor and its size.
type entry struct {
	Cursor   string
	Priority int
	Size     int
	rec      map[string]any
}

type attr struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func strAttr(k, v string) attr { return attr{Key: k, Value: map[string]any{"stringValue": v}} }

// severity maps a syslog priority to the severity number and text of OpenTelemetry (FATAL 21, ERROR 17 and 18, WARN 13, INFO 9 and 10, DEBUG 5).
func severity(p int) (int, string) {
	switch p {
	case 0, 1:
		return 21, "FATAL"
	case 2:
		return 18, "ERROR2"
	case 3:
		return 17, "ERROR"
	case 4:
		return 13, "WARN"
	case 5:
		return 10, "INFO2"
	case 7:
		return 5, "DEBUG"
	}
	return 9, "INFO"
}

// fieldText is a field of journalctl's JSON as text: a string as it is; a message that is not text, which journalctl writes as an array of byte values,
// as the bytes (anything that is not UTF-8 becomes U+FFFD); a field that was given twice, an array of strings, as the first; null (a field too large when
// --all is not given) and anything else as nothing.
func fieldText(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return ""
	}
	var s string
	switch raw[0] {
	case '"':
		if json.Unmarshal(raw, &s) != nil {
			return ""
		}
	case '[':
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil || len(items) == 0 {
			return ""
		}
		if bytes.HasPrefix(bytes.TrimSpace(items[0]), []byte(`"`)) {
			if json.Unmarshal(items[0], &s) != nil {
				return ""
			}
			break
		}
		buf := make([]byte, 0, len(items))
		for _, it := range items {
			n, err := strconv.ParseUint(string(bytes.TrimSpace(it)), 10, 8)
			if err != nil {
				return ""
			}
			buf = append(buf, byte(n))
		}
		s = string(buf)
	default:
		return ""
	}
	return strings.ToValidUTF8(s, "�")
}

// cut keeps at most max bytes of s, not through a character, and says whether it cut.
func cut(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}

// parseEntry reads one line of `journalctl --output=json`. A line that has no usable cursor or time is not an entry.
func parseEntry(line []byte) (entry, error) {
	var f map[string]json.RawMessage
	if err := json.Unmarshal(line, &f); err != nil {
		return entry{}, errors.New("not a JSON object")
	}
	cursor := fieldText(f["__CURSOR"])
	if !cursorRe.MatchString(cursor) {
		return entry{}, errors.New("no usable cursor")
	}
	us, err := strconv.ParseInt(fieldText(f["__REALTIME_TIMESTAMP"]), 10, 64)
	if err != nil || us < 0 || us > math.MaxInt64/1000 {
		return entry{}, errors.New("no usable time")
	}
	prio := defaultPriority
	if p, err := strconv.Atoi(fieldText(f["PRIORITY"])); err == nil && p >= 0 && p <= 7 {
		prio = p
	}
	msg, truncated := cut(fieldText(f["MESSAGE"]), MaxMessage)
	if truncated {
		msg += truncMarker
	}
	num, text := severity(prio)
	attrs := []attr{}
	if truncated {
		attrs = append(attrs, attr{Key: "log.truncated", Value: map[string]any{"boolValue": true}})
	}
	for _, m := range []struct{ field, key string }{
		{"_COMM", "process.executable.name"}, {"_EXE", "process.executable.path"}, {"_UID", "journal.uid"}, {"_GID", "journal.gid"}, {"_SYSTEMD_UNIT", "systemd.unit"}, {"SYSLOG_IDENTIFIER", "syslog.identifier"}, {"_TRANSPORT", "journal.transport"}, {"_BOOT_ID", "journal.boot_id"}, {"_HOSTNAME", "journal.hostname"},
	} {
		if v, _ := cut(fieldText(f[m.field]), MaxAttribute); v != "" {
			attrs = append(attrs, strAttr(m.key, v))
		}
	}
	if pid, err := strconv.ParseUint(fieldText(f["_PID"]), 10, 32); err == nil {
		// a 64-bit integer is a string in the JSON encoding of OTLP
		attrs = append(attrs, attr{Key: "process.pid", Value: map[string]any{"intValue": strconv.FormatUint(pid, 10)}})
	}
	rec := map[string]any{
		"timeUnixNano":   strconv.FormatInt(us*1000, 10),
		"severityNumber": num,
		"severityText":   text,
		"body":           map[string]any{"stringValue": msg},
		"attributes":     attrs,
	}
	enc, err := marshal(rec)
	if err != nil {
		return entry{}, err
	}
	// the size is that of the record as it is sent (an escaped control character is six bytes), not of the line read: batches are bounded by what is posted
	return entry{Cursor: cursor, Priority: prio, Size: len(enc), rec: rec}, nil
}

// marshal is json.Marshal without the escaping of < > & (valid JSON either way, and shorter).
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// buildRequest makes the ExportLogsServiceRequest of the entries: one resource (service.name osbc, the host, the version of the build), one scope.
// observed is when the shipper read them.
func buildRequest(host, version string, es []entry, observed time.Time) ([]byte, error) {
	res := []attr{strAttr("service.name", "osbc"), strAttr("host.name", host)}
	if version != "" {
		res = append(res, strAttr("service.version", version))
	}
	obs := strconv.FormatInt(observed.UnixNano(), 10)
	recs := make([]any, 0, len(es))
	for _, e := range es {
		e.rec["observedTimeUnixNano"] = obs
		recs = append(recs, e.rec)
	}
	return marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": res},
		"scopeLogs": []any{map[string]any{"scope": map[string]any{"name": "osbc.logfwd"}, "logRecords": recs}},
	}}})
}
