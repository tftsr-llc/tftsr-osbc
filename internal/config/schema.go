// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"encoding/json"
	"reflect"
	"strings"
)

// SchemaNode describes the shape of a part of the configuration document for the web interface's editor: the kind of value, and for an object its fields
// and for an array its item. It is made from the types of this package, so it cannot fall behind them (a test fills every field and checks every key).
// It says nothing of what is valid: the service checks every candidate.
type SchemaNode struct {
	// Kind is object, array, string, integer, number, boolean, or any (a value the editor shows as JSON).
	Kind   string        `json:"kind"`
	Fields []SchemaField `json:"fields,omitempty"`
	Item   *SchemaNode   `json:"item,omitempty"`
}

// SchemaField is one field of an object.
type SchemaField struct {
	Name string `json:"name"`
	// Optional is true when the document may leave the field out (omitempty, or a section that is off when it is not there).
	Optional bool       `json:"optional,omitempty"`
	Schema   SchemaNode `json:"schema"`
	// Help says in plain words what the field is for and what happens with it; Example is a realistic value (JSON) the editor shows as a placeholder and
	// starts a new section or list entry from; Choices are the values the field may take (a list of strings with Multi: any number of them).
	Help    string          `json:"help,omitempty"`
	Example json.RawMessage `json:"example,omitempty"`
	Choices []string        `json:"choices,omitempty"`
	Multi   bool            `json:"multi,omitempty"`
}

// Schema is the shape of the whole configuration document.
func Schema() *SchemaNode {
	n := nodeOf(reflect.TypeOf(Config{}), 0, "")
	return &n
}

const maxSchemaDepth = 12

func nodeOf(t reflect.Type, depth int, path string) SchemaNode {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if depth > maxSchemaDepth {
		return SchemaNode{Kind: "any"}
	}
	switch t.Kind() {
	case reflect.Struct:
		n := SchemaNode{Kind: "object"}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			at := name
			if path != "" {
				at = path + "." + name
			}
			d := fieldDocs[at]
			n.Fields = append(n.Fields, SchemaField{
				Name:     name,
				Optional: f.Type.Kind() == reflect.Pointer || strings.Contains(","+opts+",", ",omitempty,"),
				Schema:   nodeOf(f.Type, depth+1, at),
				Help:     d.Help,
				Example:  json.RawMessage(d.Example),
				Choices:  d.Choices,
				Multi:    d.Multi,
			})
		}
		return n
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return SchemaNode{Kind: "any"}
		}
		item := nodeOf(t.Elem(), depth+1, path+"[]")
		return SchemaNode{Kind: "array", Item: &item}
	case reflect.String:
		return SchemaNode{Kind: "string"}
	case reflect.Bool:
		return SchemaNode{Kind: "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return SchemaNode{Kind: "integer"}
	case reflect.Float32, reflect.Float64:
		return SchemaNode{Kind: "number"}
	}
	return SchemaNode{Kind: "any"}
}
