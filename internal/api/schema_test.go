// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type inner struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
}

type sample struct {
	Name     string            `json:"name"`
	Count    int64             `json:"count"`
	Ratio    float64           `json:"ratio"`
	On       bool              `json:"on"`
	When     time.Time         `json:"when"`
	Tags     []string          `json:"tags,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	Inner    inner             `json:"inner"`
	Maybe    *inner            `json:"maybe,omitempty"`
	List     []inner           `json:"list"`
	Raw      any               `json:"raw,omitempty"`
	Hidden   string            `json:"-"`
	NoTag    string
	private  string //nolint:unused // proves unexported fields are skipped
	Embedded        //nolint:unused // proves embedded structs are flattened
}

type Embedded struct {
	Extra string `json:"extra"`
}

func schemaJSON(t *testing.T, v any) map[string]any {
	t.Helper()
	comps := map[string]any{}
	s, err := schemaOf(v, comps)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"schema": s, "components": comps})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAStructBecomesAComponentWithItsFieldsAndRequiredList(t *testing.T) {
	out := schemaJSON(t, sample{})
	if ref := out["schema"].(map[string]any)["$ref"]; ref != "#/components/schemas/sample" {
		t.Fatalf("schema %v", out["schema"])
	}
	c := out["components"].(map[string]any)["sample"].(map[string]any)
	props := c["properties"].(map[string]any)
	want := map[string]string{"name": "string", "count": "integer", "ratio": "number", "on": "boolean", "when": "string", "extra": "string", "NoTag": "string"}
	for k, typ := range want {
		p, ok := props[k].(map[string]any)
		if !ok || p["type"] != typ {
			t.Errorf("property %q = %v, want type %s", k, props[k], typ)
		}
	}
	for _, absent := range []string{"Hidden", "private", "-", "Embedded"} {
		if _, ok := props[absent]; ok {
			t.Errorf("property %q must not be there", absent)
		}
	}
	if props["when"].(map[string]any)["format"] != "date-time" {
		t.Errorf("time: %v", props["when"])
	}
	req := map[string]bool{}
	for _, r := range c["required"].([]any) {
		req[r.(string)] = true
	}
	for _, k := range []string{"name", "count", "ratio", "on", "when", "inner", "list", "NoTag", "extra"} {
		if !req[k] {
			t.Errorf("%q should be required", k)
		}
	}
	for _, k := range []string{"tags", "labels", "maybe", "raw"} {
		if req[k] {
			t.Errorf("%q is omitempty or a pointer: not required", k)
		}
	}
	if c["additionalProperties"] != false {
		t.Errorf("a struct must refuse unknown properties, like the decoder does: %v", c["additionalProperties"])
	}
}

func TestSlicesMapsPointersAndNestedStructs(t *testing.T) {
	out := schemaJSON(t, sample{})
	props := out["components"].(map[string]any)["sample"].(map[string]any)["properties"].(map[string]any)
	if tags := props["tags"].(map[string]any); tags["type"] != "array" || tags["items"].(map[string]any)["type"] != "string" {
		t.Errorf("tags %v", tags)
	}
	if labels := props["labels"].(map[string]any); labels["type"] != "object" || labels["additionalProperties"].(map[string]any)["type"] != "string" {
		t.Errorf("labels %v", labels)
	}
	if props["inner"].(map[string]any)["$ref"] != "#/components/schemas/inner" {
		t.Errorf("inner %v", props["inner"])
	}
	if props["maybe"].(map[string]any)["$ref"] != "#/components/schemas/inner" {
		t.Errorf("a pointer to a struct is that struct: %v", props["maybe"])
	}
	if list := props["list"].(map[string]any); list["type"] != "array" || list["items"].(map[string]any)["$ref"] != "#/components/schemas/inner" {
		t.Errorf("list %v", list)
	}
	if raw := props["raw"].(map[string]any); len(raw) != 0 {
		t.Errorf("any is the empty schema: %v", raw)
	}
	if _, ok := out["components"].(map[string]any)["inner"]; !ok {
		t.Error("the nested struct has no component")
	}
}

func TestANilBodyHasNoSchemaAndAScalarIsInline(t *testing.T) {
	if s, err := schemaOf(nil, map[string]any{}); s != nil || err != nil {
		t.Error("nil must give no schema")
	}
	got, err := schemaOf("", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	s := got.(map[string]any)
	if s["type"] != "string" {
		t.Errorf("%v", s)
	}
}

func TestARawJSONValueIsFreeFormAndNotAString(t *testing.T) {
	type body struct {
		Doc json.RawMessage `json:"doc"`
	}
	comps := map[string]any{}
	if _, err := schemaOf(body{}, comps); err != nil {
		t.Fatal(err)
	}
	for _, c := range comps {
		props := c.(map[string]any)["properties"].(map[string]any)
		if d, _ := props["doc"].(map[string]any); len(d) != 0 {
			t.Fatalf("a raw JSON value must have an empty (any) schema, got %v", d)
		}
		return
	}
	t.Fatal("no component")
}

// A type the document cannot describe is an error when the server is built, not a crash.
func TestATypeWithoutASchemaIsAnErrorNotAPanic(t *testing.T) {
	type body struct {
		F chan int `json:"f"`
	}
	if _, err := schemaOf(body{}, map[string]any{}); err == nil || !strings.Contains(err.Error(), "no schema for chan int") {
		t.Errorf("got %v", err)
	}
	if _, err := schemaOf(map[string]func(){}, map[string]any{}); err == nil {
		t.Error("a map of functions has a schema")
	}
}
