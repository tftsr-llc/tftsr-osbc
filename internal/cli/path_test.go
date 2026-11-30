// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

func doc(t *testing.T, s string) map[string]any {
	t.Helper()
	m, err := DecodeDoc([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func text(t *testing.T, m map[string]any) string {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const base = `{"listen":{"address":"192.0.2.10","udp_port":5060},"trunks":[{"name":"carrier-a","host":"203.0.113.5","port":5060},{"name":"carrier-b","host":"203.0.113.6","port":5061}],"security":{"allowed_sources":["10.0.0.0/8"]}}`

func TestPathsAreParsedWithKeysIndexesAndNamedElements(t *testing.T) {
	good := []string{"listen", "listen.address", "trunks[0]", "trunks[0].host", "trunks[name=carrier-a].port", "security.allowed_sources[1]", "a.b.c", "trunks[name=with space]"}
	for _, p := range good {
		if _, err := ParsePath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	bad := []string{"", ".", "a..b", "a.", ".a", "a[", "a[]b", "a[x]", "a[-1]", "a[name=]", "a[=x]", "a b", "a.b[0][1]", "a[0]x", strings.Repeat("a.", 40) + "a", "a[99999999999999999999]"}
	for _, p := range bad {
		if _, err := ParsePath(p); err == nil {
			t.Errorf("%q was accepted", p)
		}
	}
}

func TestGetReadsValuesByPath(t *testing.T) {
	d := doc(t, base)
	for path, want := range map[string]string{
		"listen.address":              `"192.0.2.10"`,
		"listen.udp_port":             `5060`,
		"trunks[1].host":              `"203.0.113.6"`,
		"trunks[name=carrier-b].port": `5061`,
		"security.allowed_sources[0]": `"10.0.0.0/8"`,
	} {
		v, err := Get(d, path)
		b, _ := json.Marshal(v)
		if err != nil || string(b) != want {
			t.Errorf("%s: %s %v", path, b, err)
		}
	}
	for _, path := range []string{"nothing", "listen.nothing", "trunks[5]", "trunks[name=zzz]", "listen[0]", "trunks.host", "listen.address.x"} {
		if _, err := Get(d, path); err == nil {
			t.Errorf("%s: no error", path)
		}
	}
}

func TestSetChangesAndCreatesAndKeepsTypes(t *testing.T) {
	d := doc(t, base)
	steps := []struct{ path, value, want string }{
		{"listen.address", "192.0.2.99", `"listen":{"address":"192.0.2.99","udp_port":5060}`},
		{"listen.udp_port", "5070", `"udp_port":5070`},
		{"trunks[name=carrier-a].host", "203.0.113.50", `"host":"203.0.113.50"`},
		{"trunks[1].port", "9", `"port":9`},
		{"timers.ring_seconds", "120", `"timers":{"ring_seconds":120}`},
		{"emergency.numbers", `["911","933"]`, `"emergency":{"numbers":["911","933"]}`},
		{"listen.tcp_port", "5060", `"tcp_port":5060`},
		{"listen.note", `"911"`, `"note":"911"`}, // a quoted value is a string even if it looks like a number
		{"security.allowed_sources[0]", "192.0.2.0/24", `"allowed_sources":["192.0.2.0/24"]`},
	}
	for _, s := range steps {
		if err := Set(d, s.path, ParseValue(s.value)); err != nil {
			t.Fatalf("%s: %v", s.path, err)
		}
		if got := text(t, d); !strings.Contains(got, s.want) {
			t.Errorf("after %s: %s", s.path, got)
		}
	}
	for _, p := range []string{"trunks[7].host", "trunks[name=zzz].host", "listen.udp_port.x", "trunks.host"} {
		if err := Set(d, p, "x"); err == nil {
			t.Errorf("%s was set", p)
		}
	}
}

func TestLargeNumbersSurviveAndValuesAreParsedLikeAShellUserMeansThem(t *testing.T) {
	d := doc(t, `{"n":12345678901234567890}`)
	if got := text(t, d); got != `{"n":12345678901234567890}` {
		t.Errorf("a large number was changed by the round trip: %s", got)
	}
	for in, want := range map[string]string{"5": `5`, "true": `true`, "null": `null`, `"x y"`: `"x y"`, "plain text": `"plain text"`, "192.0.2.1": `"192.0.2.1"`, `{"a":1}`: `{"a":1}`, "[1,2]": `[1,2]`, "01": `"01"`} {
		b, _ := json.Marshal(ParseValue(in))
		if string(b) != want {
			t.Errorf("%q: %s, want %s", in, b, want)
		}
	}
}

func TestUnsetRemovesKeysAndElements(t *testing.T) {
	d := doc(t, base)
	if err := Unset(d, "trunks[name=carrier-a]"); err != nil {
		t.Fatal(err)
	}
	if got := text(t, d); strings.Contains(got, "carrier-a") || !strings.Contains(got, "carrier-b") {
		t.Errorf("%s", got)
	}
	if err := Unset(d, "listen.udp_port"); err != nil || strings.Contains(text(t, d), "udp_port") {
		t.Errorf("%v %s", err, text(t, d))
	}
	if err := Unset(d, "security.allowed_sources[0]"); err != nil || !strings.Contains(text(t, d), `"allowed_sources":[]`) {
		t.Errorf("%v %s", err, text(t, d))
	}
	for _, p := range []string{"nothing", "trunks[9]", "listen.nothing"} {
		if err := Unset(d, p); err == nil {
			t.Errorf("%s was removed", p)
		}
	}
}

func TestAppendAddsToAnArrayAndCreatesIt(t *testing.T) {
	d := doc(t, base)
	if err := Append(d, "trunks", ParseValue(`{"name":"carrier-c","host":"203.0.113.7","port":5062}`)); err != nil {
		t.Fatal(err)
	}
	if v, err := Get(d, "trunks[name=carrier-c].port"); err != nil || text(t, map[string]any{"v": v}) != `{"v":5062}` {
		t.Errorf("%v %v", v, err)
	}
	if err := Append(d, "routes", ParseValue(`{"name":"us"}`)); err != nil || !strings.Contains(text(t, d), `"routes":[{"name":"us"}]`) {
		t.Errorf("%v %s", err, text(t, d))
	}
	if err := Append(d, "listen", "x"); err == nil {
		t.Error("appended to an object")
	}
	if err := Append(d, "listen.address", "x"); err == nil {
		t.Error("appended to a string")
	}
}

func TestDecodeDocRefusesWhatIsNotAnObjectAndTooMuch(t *testing.T) {
	for _, s := range []string{"[]", "null", "1", `{"a":1} {"b":2}`, `{"a":`, ""} {
		if _, err := DecodeDoc([]byte(s)); err == nil {
			t.Errorf("%q", s)
		}
	}
}

func TestAFailedEditLeavesTheDocumentAsItWas(t *testing.T) {
	d := doc(t, base)
	before := text(t, d)
	for _, f := range []func() error{
		func() error { return Set(d, "a.b.c[0]", "x") },
		func() error { return Set(d, "newobj.deeper.trunks[3].host", "x") },
		func() error { return Append(d, "fresh.x[0]", "x") },
		func() error { return Append(d, "listen.address", "x") },
		func() error { return Unset(d, "trunks[9].host") },
	} {
		if err := f(); err == nil {
			t.Fatal("an edit that must fail succeeded")
		}
		if got := text(t, d); got != before {
			t.Fatalf("a failed edit left traces: %s", got)
		}
	}
}
