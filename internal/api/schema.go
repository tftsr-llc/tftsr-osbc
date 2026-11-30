// SPDX-License-Identifier: AGPL-3.0-only

// Package api is the management plane's HTTP server (docs/API.md): one route table is the source of truth for the routes, their
// permissions and the OpenAPI document, so the three cannot disagree.
package api

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"
)

var (
	timeType = reflect.TypeOf(time.Time{})
	// rawType is a JSON value kept as it came (a document inside a request): any JSON, not the base64 string its byte slice type suggests.
	rawType = reflect.TypeOf(json.RawMessage{})
)

// schemaOf returns the JSON Schema of the Go value's type, with every struct type put in comps (the document's components/schemas) and
// referred to by $ref. A nil value has no schema. Field names and "omitempty" follow encoding/json, and a struct refuses unknown
// properties, as the request decoder does.
func schemaOf(v any, comps map[string]any) any {
	if v == nil {
		return nil
	}
	return typeSchema(reflect.TypeOf(v), comps)
}

func typeSchema(t reflect.Type, comps map[string]any) any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == timeType {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	if t == rawType {
		return map[string]any{}
	}
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return map[string]any{"type": "string", "format": "byte"}
		}
		return map[string]any{"type": "array", "items": typeSchema(t.Elem(), comps)}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": typeSchema(t.Elem(), comps)}
	case reflect.Interface:
		return map[string]any{}
	case reflect.Struct:
		return structRef(t, comps)
	}
	panic(fmt.Sprintf("api: no schema for %s", t))
}

// componentName gives a struct type its name in the document: its own, with a number added when another type already has it.
func componentName(t reflect.Type, comps map[string]any) string {
	base := t.Name()
	if base == "" {
		base = "Object"
	}
	for n := 0; ; n++ {
		name := base
		if n > 0 {
			name = fmt.Sprintf("%s_%d", base, n)
		}
		c, ok := comps[name].(map[string]any)
		if !ok || c["x-go-type"] == t.String() {
			return name
		}
	}
}

func structRef(t reflect.Type, comps map[string]any) any {
	name := componentName(t, comps)
	ref := map[string]any{"$ref": "#/components/schemas/" + name}
	if _, done := comps[name]; done {
		return ref
	}
	comp := map[string]any{"type": "object", "additionalProperties": false, "x-go-type": t.String()}
	comps[name] = comp // registered before its fields, so a type that contains itself ends
	props := map[string]any{}
	var required []string
	collect(t, comps, props, &required)
	comp["properties"] = props
	sort.Strings(required)
	if len(required) > 0 {
		comp["required"] = required
	}
	return ref
}

// collect adds the fields of t (those of embedded structs without a tag too) the way encoding/json sees them.
func collect(t reflect.Type, comps map[string]any, props map[string]any, required *[]string) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct && ft != timeType {
				collect(ft, comps, props, required)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		props[name] = typeSchema(f.Type, comps)
		optional := f.Type.Kind() == reflect.Pointer || strings.Contains(","+opts+",", ",omitempty,") || strings.Contains(","+opts+",", ",omitzero,")
		if !optional && f.Type.Kind() != reflect.Interface {
			*required = append(*required, name)
		}
	}
}
