// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"errors"
	"fmt"
	"strings"
)

// escapeFilter makes a text one literal value of an LDAP search filter (RFC 4515): the five characters that have a meaning, and every
// byte that is not plain printable ASCII, become \HH. A user name typed into a login box passes only through this.
func escapeFilter(s string) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '*' || c == '(' || c == ')' || c == '\\' {
			b.WriteByte('\\')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// fillFilter puts escaped values in the {name} placeholders of a template; a placeholder that is left is an error.
func fillFilter(tmpl string, vals map[string]string) (string, error) {
	out := tmpl
	for k, v := range vals {
		out = strings.ReplaceAll(out, "{"+k+"}", escapeFilter(v))
	}
	if strings.ContainsAny(out, "{}") {
		return "", errors.New("the filter has a placeholder that is not known")
	}
	return out, nil
}

// buildFilter is fillFilter for a template that must hold every placeholder of vals.
func buildFilter(tmpl string, vals map[string]string) (string, error) {
	for k := range vals {
		if !strings.Contains(tmpl, "{"+k+"}") {
			return "", fmt.Errorf("the filter has no {%s}", k)
		}
	}
	return fillFilter(tmpl, vals)
}

// checkFilterTemplate says whether a template holds the required placeholder (and no other than the optional ones) and is a filter once filled.
func checkFilterTemplate(tmpl, required string, optional ...string) error {
	if !strings.Contains(tmpl, "{"+required+"}") {
		return fmt.Errorf("the filter has no {%s}", required)
	}
	vals := map[string]string{required: "x"}
	for _, o := range optional {
		vals[o] = "x"
	}
	f, err := fillFilter(tmpl, vals)
	if err != nil {
		return err
	}
	_, err = parseFilter(f)
	return err
}

type filterKind int

const (
	fAnd filterKind = iota
	fOr
	fNot
	fEqual
	fSub
	fGE
	fLE
	fPresent
	fApprox
)

type filterNode struct {
	kind  filterKind
	attr  string
	value string   // fEqual, fGE, fLE, fApprox (unescaped)
	subs  []string // fSub: the parts around the stars; "" first means no initial, "" last no final
	kids  []*filterNode
}

const maxFilterDepth = 16

// parseFilter reads the string form of a filter (RFC 4515) into a tree.
func parseFilter(s string) (*filterNode, error) {
	if len(s) == 0 || len(s) > 4096 {
		return nil, errors.New("the filter is empty or too long")
	}
	n, rest, err := parseItem(s, 0)
	if err != nil {
		return nil, err
	}
	if rest != "" {
		return nil, errors.New("the filter has text after its end")
	}
	return n, nil
}

func parseItem(s string, depth int) (*filterNode, string, error) {
	if depth > maxFilterDepth {
		return nil, "", errors.New("the filter is nested too deep")
	}
	if s == "" || s[0] != '(' {
		return nil, "", errors.New("a filter item starts with (")
	}
	s = s[1:]
	if s == "" {
		return nil, "", errors.New("the filter ends too soon")
	}
	switch s[0] {
	case '&', '|', '!':
		kind := map[byte]filterKind{'&': fAnd, '|': fOr, '!': fNot}[s[0]]
		s = s[1:]
		n := &filterNode{kind: kind}
		for s != "" && s[0] == '(' {
			k, rest, err := parseItem(s, depth+1)
			if err != nil {
				return nil, "", err
			}
			n.kids = append(n.kids, k)
			s = rest
		}
		if len(n.kids) == 0 || (kind == fNot && len(n.kids) != 1) {
			return nil, "", errors.New("an AND or OR has items, a NOT has one")
		}
		if s == "" || s[0] != ')' {
			return nil, "", errors.New("the filter has a ( that is not closed")
		}
		return n, s[1:], nil
	}
	end := strings.IndexByte(s, ')')
	if end < 0 {
		return nil, "", errors.New("the filter has a ( that is not closed")
	}
	item, rest := s[:end], s[end+1:]
	if strings.ContainsRune(item, '(') {
		return nil, "", errors.New("an item has a ( that is not part of a value")
	}
	op := strings.IndexAny(item, "=<>~:")
	if op <= 0 {
		return nil, "", errors.New("an item has no attribute or no comparison")
	}
	attr := item[:op]
	if !validAttr(attr) {
		return nil, "", errors.New("an attribute name is not valid")
	}
	var kind filterKind
	var raw string
	switch {
	case item[op] == ':':
		return nil, "", errors.New("extensible matches are not supported")
	case item[op] == '=':
		kind, raw = fEqual, item[op+1:]
	case strings.HasPrefix(item[op:], ">="):
		kind, raw = fGE, item[op+2:]
	case strings.HasPrefix(item[op:], "<="):
		kind, raw = fLE, item[op+2:]
	case strings.HasPrefix(item[op:], "~="):
		kind, raw = fApprox, item[op+2:]
	default:
		return nil, "", errors.New("an item has no comparison")
	}
	if kind == fEqual && raw == "*" {
		return &filterNode{kind: fPresent, attr: attr}, rest, nil
	}
	if kind == fEqual && strings.Contains(raw, "*") {
		parts := strings.Split(raw, "*")
		n := &filterNode{kind: fSub, attr: attr}
		for _, p := range parts {
			v, err := unescapeValue(p)
			if err != nil {
				return nil, "", err
			}
			n.subs = append(n.subs, v)
		}
		if strings.Trim(raw, "*") == "" {
			return nil, "", errors.New("a substring match needs some text")
		}
		return n, rest, nil
	}
	v, err := unescapeValue(raw)
	if err != nil {
		return nil, "", err
	}
	return &filterNode{kind: kind, attr: attr, value: v}, rest, nil
}

func validAttr(a string) bool {
	if a == "" || len(a) > 128 {
		return false
	}
	for _, c := range a {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !letter && (c < '0' || c > '9') && c != '-' && c != '.' && c != ';' {
			return false
		}
	}
	return true
}

func unescapeValue(s string) (string, error) {
	if !strings.ContainsRune(s, '\\') {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", errors.New("an escape in a value is cut short")
		}
		hi, ok1 := hexVal(s[i+1])
		lo, ok2 := hexVal(s[i+2])
		if !ok1 || !ok2 {
			return "", errors.New("an escape in a value is not two hex digits")
		}
		b.WriteByte(hi<<4 | lo)
		i += 2
	}
	return b.String(), nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// encode turns the tree into the BER form of a Filter.
func (n *filterNode) encode() []byte {
	switch n.kind {
	case fAnd, fOr:
		var kids []byte
		for _, k := range n.kids {
			kids = append(kids, k.encode()...)
		}
		tag := byte(0xa0)
		if n.kind == fOr {
			tag = 0xa1
		}
		return tlv(tag, kids)
	case fNot:
		return tlv(0xa2, n.kids[0].encode())
	case fEqual:
		return tlv(0xa3, cat(berStr(n.attr), berStr(n.value)))
	case fGE:
		return tlv(0xa5, cat(berStr(n.attr), berStr(n.value)))
	case fLE:
		return tlv(0xa6, cat(berStr(n.attr), berStr(n.value)))
	case fApprox:
		return tlv(0xa8, cat(berStr(n.attr), berStr(n.value)))
	case fPresent:
		return tlv(0x87, []byte(n.attr))
	case fSub:
		var parts []byte
		last := len(n.subs) - 1
		for i, p := range n.subs {
			if p == "" {
				continue
			}
			tag := byte(0x81) // any
			switch i {
			case 0:
				tag = 0x80 // initial
			case last:
				tag = 0x82 // final
			}
			parts = append(parts, tlv(tag, []byte(p))...)
		}
		return tlv(0xa4, cat(berStr(n.attr), tlv(tagSequence, parts)))
	}
	return nil
}
