// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"strings"
	"testing"
)

func TestEscapeFilterEscapesEveryMetacharacter(t *testing.T) {
	cases := map[string]string{
		"alice":        "alice",
		"a*b":          `a\2ab`,
		"a(b)c":        `a\28b\29c`,
		`a\b`:          `a\5cb`,
		"a\x00b":       `a\00b`,
		"*)(uid=*))(|": `\2a\29\28uid=\2a\29\29\28|`,
		"é":            `\c3\a9`,
		"a\nb":         `a\0ab`,
	}
	for in, want := range cases {
		if got := escapeFilter(in); got != want {
			t.Errorf("escapeFilter(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAFilterTemplateTakesTheValueAsOneLiteral(t *testing.T) {
	for _, evil := range []string{"*", "*)(uid=*))(|(uid=*", "admin)(|(a=b", `\29`, "a*", "*a"} {
		f, err := buildFilter("(&(objectClass=person)(uid={username}))", map[string]string{"username": evil})
		if err != nil {
			t.Fatal(err)
		}
		node, err := parseFilter(f)
		if err != nil {
			t.Fatalf("%q: %v", f, err)
		}
		// the tree is (&(objectClass=person)(uid=<evil as one value>)): two equality tests under an AND, and nothing else
		if node.kind != fAnd || len(node.kids) != 2 {
			t.Fatalf("%q parsed to %+v", evil, node)
		}
		eq := node.kids[1]
		if eq.kind != fEqual || eq.attr != "uid" || eq.value != evil {
			t.Fatalf("the value %q did not stay one literal: %+v", evil, eq)
		}
	}
}

func TestParseFilterAcceptsTheFormsAndRefusesTheRest(t *testing.T) {
	good := []string{"(uid=alice)", "(&(a=b)(c=d))", "(|(a=b)(!(c=d)))", "(cn=*)", "(cn=a*b*c)", "(age>=3)", "(age<=3)", "(cn~=x)", `(cn=a\2ab)`, "(member=cn=a,dc=x)"}
	for _, g := range good {
		if _, err := parseFilter(g); err != nil {
			t.Errorf("%q: %v", g, err)
		}
	}
	bad := []string{"", "uid=alice", "(uid=alice", "(uid=alice))", "(&)", "(uid)", "(=x)", `(uid=a\zz)`, `(uid=a\2)`, "(uid=a(b)", "(uid=a)(b=c)", "(!(a=b)(c=d))", "(a:=b)", "(" + strings.Repeat("(&", 40) + "a=b" + strings.Repeat(")", 41) + ")"}
	for _, b := range bad {
		if _, err := parseFilter(b); err == nil {
			t.Errorf("%q was accepted", b)
		}
	}
}

func TestATemplateNeedsItsPlaceholdersAndKnownOnes(t *testing.T) {
	if _, err := buildFilter("(uid=alice)", map[string]string{"username": "x"}); err == nil {
		t.Error("a template without the placeholder was accepted")
	}
	if _, err := buildFilter("(uid={nope})", map[string]string{"username": "x"}); err == nil {
		t.Error("an unknown placeholder was accepted")
	}
	if err := checkFilterTemplate("(uid={username})", "username"); err != nil {
		t.Error(err)
	}
	if err := checkFilterTemplate("(uid={username}", "username"); err == nil {
		t.Error("a template that is not a filter was accepted")
	}
}
