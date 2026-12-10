// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Bounds of any document this package decodes.
const (
	maxDocument = 64 << 10
	maxDepth    = 24
	maxElements = 1500
	maxAttrs    = 24
	maxText     = 32 << 10 // a posList of the largest polygon fits
)

// The decoder's own errors can quote the document, which can hold a location: only these fixed texts leave the package.
var (
	errDocSize      = errors.New("document is empty or too large")
	errDocEncoding  = errors.New("document is not UTF-8")
	errDocDirective = errors.New("document type declarations are refused")
	errDocLimits    = errors.New("document is too deep or too large")
	errDocSyntax    = errors.New("document is not well formed XML")
)

type node struct {
	name     xml.Name // Space is the namespace URI
	attr     []xml.Attr
	text     strings.Builder
	children []*node
}

// parseXML decodes b into a bounded tree. A directive (DOCTYPE) is refused, so no entity can be declared, and the decoder expands only
// the predefined entities and character references.
func parseXML(b []byte) (*node, error) {
	if len(b) == 0 || len(b) > maxDocument {
		return nil, errDocSize
	}
	if !utf8.Valid(b) {
		return nil, errDocEncoding
	}
	dec := xml.NewDecoder(bytes.NewReader(b)) // no CharsetReader: any other declared encoding is an error
	var root *node
	var stack []*node
	elements := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errDocSyntax
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, errDocDirective
		case xml.StartElement:
			elements++
			if elements > maxElements || len(stack) >= maxDepth || len(t.Attr) > maxAttrs {
				return nil, errDocLimits
			}
			n := &node{name: t.Name, attr: t.Attr}
			switch {
			case len(stack) > 0:
				p := stack[len(stack)-1]
				p.children = append(p.children, n)
			case root == nil:
				root = n
			default:
				return nil, errDocSyntax
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) > 0 {
				n := stack[len(stack)-1]
				if n.text.Len()+len(t) > maxText {
					return nil, errDocLimits
				}
				n.text.Write(t)
			}
		}
	}
	if root == nil || len(stack) != 0 {
		return nil, errDocSyntax
	}
	return root, nil
}

func (n *node) is(space, local string) bool { return n.name.Space == space && n.name.Local == local }

func (n *node) child(space, local string) *node {
	for _, c := range n.children {
		if c.is(space, local) {
			return c
		}
	}
	return nil
}

func (n *node) childrenNamed(space, local string) []*node {
	var out []*node
	for _, c := range n.children {
		if c.is(space, local) {
			out = append(out, c)
		}
	}
	return out
}

// value is the element's own text without the surrounding white space.
func (n *node) value() string { return strings.TrimSpace(n.text.String()) }

// attribute returns an attribute without a namespace.
func (n *node) attribute(local string) string {
	for _, a := range n.attr {
		if a.Name.Space == "" && a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func escape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // a Builder does not fail
	return b.String()
}
