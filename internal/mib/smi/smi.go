// SPDX-License-Identifier: AGPL-3.0-only

// Package smi reads the definitions of the MIB modules of the product, for the tests that keep the modules and the code the same.
package smi

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Object is one definition of a module: what it is (OBJECT-TYPE, NOTIFICATION-TYPE and so on), its syntax as written, its access and its OID.
type Object struct {
	Name, Kind, Syntax, Access, OID string
	Members                         []string // the objects of a notification or a group, the index of a row
}

var (
	defRe     = regexp.MustCompile(`(?m)^([a-z]\w*)\s+(MODULE-IDENTITY|OBJECT-TYPE|NOTIFICATION-TYPE|OBJECT-GROUP|NOTIFICATION-GROUP|MODULE-COMPLIANCE|OBJECT IDENTIFIER)\s`)
	assignRe  = regexp.MustCompile(`::=\s*\{\s*(\w+)((?:\s+\d+)+)\s*\}`)
	syntaxRe  = regexp.MustCompile(`(?s)\bSYNTAX\s+(.+?)\s+(?:UNITS|MAX-ACCESS)\s`)
	accessRe  = regexp.MustCompile(`\bMAX-ACCESS\s+(\S+)`)
	membersRe = regexp.MustCompile(`(?s)\b(?:OBJECTS|NOTIFICATIONS|INDEX)\s*\{([^}]*)\}`)
	quoteRe   = regexp.MustCompile(`"[^"]*"`)
	commentRe = regexp.MustCompile(`(?m)--.*$`)
)

// Parse reads the definitions of a module in the plain layout of ours (every definition at the start of a line); it is no general SMI
// compiler.
func Parse(text string) ([]Object, error) {
	text = commentRe.ReplaceAllString(quoteRe.ReplaceAllString(text, `""`), "")
	oids := map[string]string{"enterprises": "1.3.6.1.4.1"}
	at := defRe.FindAllStringSubmatchIndex(text, -1)
	var out []Object
	var parent, arcs []string
	for i, m := range at {
		end := len(text)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		body := text[m[0]:end]
		o := Object{Name: text[m[2]:m[3]], Kind: text[m[4]:m[5]]}
		a := assignRe.FindStringSubmatch(body)
		if a == nil {
			return nil, errors.New("smi: " + o.Name + " has no OID")
		}
		if s := syntaxRe.FindStringSubmatch(body); s != nil {
			o.Syntax = strings.Join(strings.Fields(s[1]), " ")
		}
		if s := accessRe.FindStringSubmatch(body); s != nil {
			o.Access = s[1]
		}
		if s := membersRe.FindStringSubmatch(body); s != nil {
			o.Members = strings.FieldsFunc(s[1], func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
		}
		out, parent, arcs = append(out, o), append(parent, a[1]), append(arcs, strings.Join(strings.Fields(a[2]), "."))
	}
	for range out { // a parent may be defined after its child
		for i := range out {
			if p := oids[parent[i]]; p != "" && out[i].OID == "" {
				out[i].OID = p + "." + arcs[i]
				oids[out[i].Name] = out[i].OID
			}
		}
	}
	for _, o := range out {
		if o.OID == "" {
			return nil, errors.New("smi: the parent of " + o.Name + " is not defined")
		}
	}
	return out, nil
}

// LessOID compares two OIDs in dotted form in the order of the tree.
func LessOID(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			m, _ := strconv.ParseUint(x[i], 10, 32)
			n, _ := strconv.ParseUint(y[i], 10, 32)
			return m < n
		}
	}
	return len(x) < len(y)
}

// Tag is the first octet of a value of a syntax on the wire (RFC 3416), or 0 for a syntax our modules do not use.
func Tag(syntax string) byte {
	base, _, _ := strings.Cut(syntax, " (")
	base, _, _ = strings.Cut(base, " {")
	switch base {
	case "INTEGER", "Integer32", "TruthValue":
		return 0x02
	case "SnmpAdminString", "DisplayString", "DateAndTime", "OCTET STRING":
		return 0x04
	case "OBJECT IDENTIFIER":
		return 0x06
	case "Counter32":
		return 0x41
	case "Gauge32", "Unsigned32":
		return 0x42
	case "TimeTicks":
		return 0x43
	case "Counter64":
		return 0x46
	}
	return 0
}
