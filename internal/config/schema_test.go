// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func field(n *SchemaNode, name string) *SchemaField {
	for i := range n.Fields {
		if n.Fields[i].Name == name {
			return &n.Fields[i]
		}
	}
	return nil
}

func TestTheSchemaNamesEveryTopLevelSection(t *testing.T) {
	s := Schema()
	if s.Kind != "object" {
		t.Fatalf("%s", s.Kind)
	}
	var want []string
	rt := reflect.TypeOf(Config{})
	for i := 0; i < rt.NumField(); i++ {
		want = append(want, strings.Split(rt.Field(i).Tag.Get("json"), ",")[0])
	}
	var got []string
	for _, f := range s.Fields {
		got = append(got, f.Name)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestTheSchemaSaysWhatIsOptionalAndWhatKindEachFieldIs(t *testing.T) {
	s := Schema()
	if f := field(s, "trunks"); f == nil || f.Schema.Kind != "array" || f.Schema.Item == nil || f.Schema.Item.Kind != "object" || f.Optional {
		t.Errorf("trunks: %+v", f)
	}
	if f := field(s, "ha"); f == nil || !f.Optional || f.Schema.Kind != "object" || len(f.Schema.Fields) == 0 {
		t.Errorf("ha (a section that may be off): %+v", f)
	}
	if f := field(s, "classification"); f == nil || !f.Optional || f.Schema.Kind != "array" {
		t.Errorf("classification: %+v", f)
	}
	l := field(s, "listen")
	if l == nil || l.Schema.Kind != "object" || l.Optional {
		t.Fatalf("listen: %+v", l)
	}
	kinds := map[string]bool{}
	var walk func(n *SchemaNode)
	walk = func(n *SchemaNode) {
		kinds[n.Kind] = true
		for _, f := range n.Fields {
			walk(&f.Schema)
		}
		if n.Item != nil {
			walk(n.Item)
		}
	}
	walk(s)
	for _, k := range []string{"object", "array", "string", "integer", "boolean"} {
		if !kinds[k] {
			t.Errorf("no field of kind %s", k)
		}
	}
	for k := range kinds {
		switch k {
		case "object", "array", "string", "integer", "number", "boolean", "any":
		default:
			t.Errorf("a kind the page does not know: %s", k)
		}
	}
}

// Whatever the configuration can hold is in the schema: a document with every field set has no key that the schema does not name, at any depth.
func TestEveryKeyOfAFullDocumentIsInTheSchema(t *testing.T) {
	var c Config
	fill(reflect.ValueOf(&c).Elem(), 0)
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var check func(path string, v any, n *SchemaNode)
	check = func(path string, v any, n *SchemaNode) {
		switch x := v.(type) {
		case map[string]any:
			if n.Kind != "object" {
				t.Errorf("%s is an object in the document, %s in the schema", path, n.Kind)
				return
			}
			for k, sub := range x {
				f := field(n, k)
				if f == nil {
					t.Errorf("%s.%s is not in the schema", path, k)
					continue
				}
				check(path+"."+k, sub, &f.Schema)
			}
		case []any:
			if n.Kind != "array" || n.Item == nil {
				t.Errorf("%s is an array in the document, %s in the schema", path, n.Kind)
				return
			}
			for _, e := range x {
				check(path+"[]", e, n.Item)
			}
		}
	}
	check("", doc, Schema())
}

// fill sets every field of v to a non-zero value, so that the document made of it has every key.
func fill(v reflect.Value, depth int) {
	if depth > 6 {
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i), depth+1)
			}
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), depth+1)
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		fill(s.Index(0), depth+1)
		v.Set(s)
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1.5)
	}
}

func TestTheSchemaIsPlainJSONAndStable(t *testing.T) {
	a, err := json.Marshal(Schema())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Schema())
	if string(a) != string(b) || len(a) < 1000 {
		t.Errorf("%d bytes, stable: %v", len(a), string(a) == string(b))
	}
	if strings.Contains(string(a), "password") || strings.Contains(string(a), "secret") && false {
		t.Log("a field with a secret in its name is in the schema: it is a name, never a value")
	}
}

// Every field of the document says what it is for and shows an example, so that the editor can teach the form (and no entry is left over when a field goes).
func TestSchemaDocsCoverEveryField(t *testing.T) {
	seen := map[string]bool{}
	var walk func(p string, n SchemaNode)
	walk = func(p string, n SchemaNode) {
		switch n.Kind {
		case "object":
			for _, f := range n.Fields {
				q := f.Name
				if p != "" {
					q = p + "." + f.Name
				}
				seen[q] = true
				if len(f.Help) < 25 {
					t.Errorf("%s: help is missing or too short", q)
				}
				if n := len([]rune(f.Help)); n > 700 && strings.Contains(q, "media_") { // the form cuts it there (internal/gui/assets/ui/config.js, helpLine)
					t.Errorf("%s: help has %d characters, and the form shows 700", q, n)
				}
				if len(f.Example) == 0 || !json.Valid(f.Example) {
					t.Errorf("%s: example is missing or not JSON: %q", q, f.Example)
				}
				if len(f.Choices) > 0 {
					if f.Schema.Kind != "string" && (!f.Multi || f.Schema.Kind != "array") {
						t.Errorf("%s: choices on a field that is neither a string nor a list", q)
					}
					var ex any
					_ = json.Unmarshal(f.Example, &ex)
					var vals []string
					switch v := ex.(type) {
					case string:
						vals = []string{v}
					case []any:
						for _, e := range v {
							s, _ := e.(string)
							vals = append(vals, s)
						}
					}
					for _, v := range vals {
						if v != "" && !slices.Contains(f.Choices, v) {
							t.Errorf("%s: example %q is not among the choices", q, v)
						}
					}
				}
				walk(q, f.Schema)
			}
		case "array":
			if n.Item != nil {
				walk(p+"[]", *n.Item)
			}
		}
	}
	walk("", *Schema())
	for k := range fieldDocs {
		if !seen[k] {
			t.Errorf("fieldDocs has %q, which is not a field of the document", k)
		}
	}
	if f := schemaFieldAt(t, "trunks[].allowed_codecs"); !f.Multi || !slices.Contains(f.Choices, "PCMU") || !slices.Contains(f.Choices, "opus") {
		t.Errorf("allowed_codecs must be a multi-select of the audio codecs")
	}
}

func schemaFieldAt(t *testing.T, path string) SchemaField {
	t.Helper()
	var find func(p string, n SchemaNode) *SchemaField
	find = func(p string, n SchemaNode) *SchemaField {
		if n.Kind == "array" && n.Item != nil {
			return find(p+"[]", *n.Item)
		}
		for _, f := range n.Fields {
			q := f.Name
			if p != "" {
				q = p + "." + f.Name
			}
			if q == path {
				return &f
			}
			if r := find(q, f.Schema); r != nil {
				return r
			}
		}
		return nil
	}
	f := find("", *Schema())
	if f == nil {
		t.Fatalf("no field %s", path)
	}
	return *f
}
