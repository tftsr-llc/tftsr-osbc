// SPDX-License-Identifier: AGPL-3.0-only

// Package cli is the command line client of the management API: a thin client, so the GUI, the API and the CLI always agree. It edits
// the candidate configuration as a JSON document by path (the server validates it strictly when it is stored), and runs the same
// operations the API offers.
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// maxPathSteps bounds how deep a path may go.
const maxPathSteps = 16

type step struct {
	key   string
	idx   int    // -1: none
	field string // a selector key=value: the element of the array whose field is value
	value string
	named bool
}

// ParsePath parses a path like `listen.address`, `trunks[0].host` or `trunks[name=carrier-a].port`: keys separated by dots, each
// optionally followed by one selector, an index or key=value.
func ParsePath(p string) ([]step, error) {
	if p == "" {
		return nil, errors.New("an empty path")
	}
	var out []step
	rest := p
	for {
		s := step{idx: -1}
		i := strings.IndexAny(rest, ".[")
		key := rest
		if i >= 0 {
			key = rest[:i]
		}
		if key == "" || strings.ContainsAny(key, " \t]=") {
			return nil, fmt.Errorf("%q: a name is missing or has a character a name does not have", p)
		}
		s.key = key
		if i < 0 {
			rest = ""
		} else {
			rest = rest[i:]
		}
		if strings.HasPrefix(rest, "[") {
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				return nil, fmt.Errorf("%q: a [ is not closed", p)
			}
			sel := rest[1:end]
			rest = rest[end+1:]
			if f, v, ok := strings.Cut(sel, "="); ok {
				if f == "" || v == "" {
					return nil, fmt.Errorf("%q: a selector is key=value", p)
				}
				s.field, s.value, s.named = f, v, true
			} else {
				n, err := strconv.Atoi(sel)
				if err != nil || n < 0 || sel == "" || (len(sel) > 1 && sel[0] == '0') {
					return nil, fmt.Errorf("%q: [%s] is neither an index nor key=value", p, sel)
				}
				s.idx = n
			}
		}
		out = append(out, s)
		if len(out) > maxPathSteps {
			return nil, fmt.Errorf("%q: more than %d steps", p, maxPathSteps)
		}
		if rest == "" {
			return out, nil
		}
		if !strings.HasPrefix(rest, ".") {
			return nil, fmt.Errorf("%q: unexpected %q", p, rest)
		}
		rest = rest[1:]
		if rest == "" {
			return nil, fmt.Errorf("%q: ends in a dot", p)
		}
	}
}

// DecodeDoc reads a JSON object, keeping numbers exactly as written.
func DecodeDoc(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the document")
	}
	return m, nil
}

// ParseValue turns what a user typed into a JSON value: valid JSON is taken as it is (5, true, null, "text", [..], {..}), anything else is a
// string. A number with a leading zero is a string (an address or a prefix such as 01 is not a number).
func ParseValue(s string) any {
	t := strings.TrimSpace(s)
	if len(t) > 1 && t[0] == '0' && t[1] != '.' && t[1] != 'e' && t[1] != 'E' {
		return s
	}
	dec := json.NewDecoder(strings.NewReader(t))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return s
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return s
	}
	return v
}

// element finds the array element a selector names.
func element(arr []any, s step) (int, error) {
	if s.named {
		for i, e := range arr {
			if m, ok := e.(map[string]any); ok {
				if v, ok := m[s.field]; ok && fmt.Sprint(v) == s.value {
					return i, nil
				}
			}
		}
		return 0, fmt.Errorf("no element with %s=%s in %s", s.field, s.value, s.key)
	}
	if s.idx >= len(arr) {
		return 0, fmt.Errorf("%s has %d elements, not %d", s.key, len(arr), s.idx+1)
	}
	return s.idx, nil
}

func hasSelector(s step) bool { return s.named || s.idx >= 0 }

// Get returns the value at the path.
func Get(doc map[string]any, path string) (any, error) {
	steps, err := ParsePath(path)
	if err != nil {
		return nil, err
	}
	var cur any = doc
	for _, s := range steps {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: not an object", s.key)
		}
		v, ok := m[s.key]
		if !ok {
			return nil, fmt.Errorf("%s: not there", s.key)
		}
		if hasSelector(s) {
			arr, ok := v.([]any)
			if !ok {
				return nil, fmt.Errorf("%s: not a list", s.key)
			}
			i, err := element(arr, s)
			if err != nil {
				return nil, err
			}
			v = arr[i]
		}
		cur = v
	}
	return cur, nil
}

// walk goes to the parent of the last step and returns it with the last step; missing objects on the way are made when create is set.
func walk(doc map[string]any, steps []step, create bool) (map[string]any, step, error) {
	cur := doc
	for _, s := range steps[:len(steps)-1] {
		v, ok := cur[s.key]
		if !ok {
			if !create || hasSelector(s) {
				return nil, step{}, fmt.Errorf("%s: not there", s.key)
			}
			n := map[string]any{}
			cur[s.key] = n
			cur = n
			continue
		}
		if hasSelector(s) {
			arr, ok := v.([]any)
			if !ok {
				return nil, step{}, fmt.Errorf("%s: not a list", s.key)
			}
			i, err := element(arr, s)
			if err != nil {
				return nil, step{}, err
			}
			v = arr[i]
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil, step{}, fmt.Errorf("%s: not an object", s.key)
		}
		cur = m
	}
	return cur, steps[len(steps)-1], nil
}

// edit runs f on a copy of the document and puts the copy in place only if f succeeded: an edit that fails leaves no trace (no object made on
// the way to a place that turned out not to exist).
func edit(doc map[string]any, f func(map[string]any) error) error {
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	c, err := DecodeDoc(b)
	if err != nil {
		return err
	}
	if err := f(c); err != nil {
		return err
	}
	for k := range doc {
		delete(doc, k)
	}
	for k, v := range c {
		doc[k] = v
	}
	return nil
}

// Set puts value at the path. Objects on the way are made; a list element must exist.
func Set(doc map[string]any, path string, value any) error {
	return edit(doc, func(d map[string]any) error { return set(d, path, value) })
}

func set(doc map[string]any, path string, value any) error {
	steps, err := ParsePath(path)
	if err != nil {
		return err
	}
	parent, last, err := walk(doc, steps, true)
	if err != nil {
		return err
	}
	if !hasSelector(last) {
		parent[last.key] = value
		return nil
	}
	arr, ok := parent[last.key].([]any)
	if !ok {
		return fmt.Errorf("%s: not a list", last.key)
	}
	i, err := element(arr, last)
	if err != nil {
		return err
	}
	arr[i] = value
	return nil
}

// Unset removes the key or the list element at the path.
func Unset(doc map[string]any, path string) error {
	return edit(doc, func(d map[string]any) error { return unset(d, path) })
}

func unset(doc map[string]any, path string) error {
	steps, err := ParsePath(path)
	if err != nil {
		return err
	}
	parent, last, err := walk(doc, steps, false)
	if err != nil {
		return err
	}
	v, ok := parent[last.key]
	if !ok {
		return fmt.Errorf("%s: not there", last.key)
	}
	if !hasSelector(last) {
		delete(parent, last.key)
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		return fmt.Errorf("%s: not a list", last.key)
	}
	i, err := element(arr, last)
	if err != nil {
		return err
	}
	parent[last.key] = append(append([]any{}, arr[:i]...), arr[i+1:]...)
	return nil
}

// Append adds value to the list at the path (made when it is not there).
func Append(doc map[string]any, path string, value any) error {
	return edit(doc, func(d map[string]any) error { return appendTo(d, path, value) })
}

func appendTo(doc map[string]any, path string, value any) error {
	steps, err := ParsePath(path)
	if err != nil {
		return err
	}
	parent, last, err := walk(doc, steps, true)
	if err != nil {
		return err
	}
	if hasSelector(last) {
		return errors.New("append takes the path of a list, not of an element")
	}
	v, ok := parent[last.key]
	if !ok {
		parent[last.key] = []any{value}
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		return fmt.Errorf("%s: not a list", last.key)
	}
	parent[last.key] = append(arr, value)
	return nil
}
