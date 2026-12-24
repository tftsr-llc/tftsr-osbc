// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A $var of Kamailio's script is never null: given a value that is missing (an htable entry, a dialog variable, a header that is not there) it holds the number 0,
// and so does the value of a transformation of a $var. A comparison of one with $null is therefore decided when it is written, and what it guards against happens: the record of a call
// that was taken over was lost for it. The value itself is compared ($sht(t=>k) == $null), or read as text ("" + $sht(t=>k)) and compared with "".
var nullChecks = []*regexp.Regexp{
	regexp.MustCompile(`\$var\(\w+\)\s*[!=]=\s*\$null`),
	regexp.MustCompile(`\$\(var\(\w+\)(\{[^}\n]*\})+\)\s*[!=]=\s*\$null`),
	regexp.MustCompile(`\$null\s*[!=]=\s*\$\(?var\(`),
	regexp.MustCompile(`(is_null|pv_isset)\("\$var\(`),
}

func nullChecksIn(text string) []string {
	var out []string
	for i, l := range strings.Split(text, "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") {
			continue
		}
		for _, re := range nullChecks {
			if m := re.FindString(l); m != "" {
				out = append(out, strings.TrimSpace(m)+fmt.Sprintf(" (line %d)", i+1))
			}
		}
	}
	return out
}

var (
	bareRead   = regexp.MustCompile(`\$var\((\w+)\)\s*=\s*\$\(?(sht|dlg_var|avp)\([^;+"]*;`)
	emptyCheck = regexp.MustCompile(`\$var\((\w+)\)\s*[!=]=\s*\\?"\\?"`)
)

// bareReadsIn finds what the null checks above cannot: a $var that is given an htable entry, a dialog variable or an $avp as it is, and is compared with "" somewhere (the routes hand each other
// their variables, so the whole of the texts is looked at). For a value that is missing the $var holds the number 0, which is not "". Read as text ("" + $sht(t=>k)) it is "".
func bareReadsIn(texts ...string) []string {
	var out []string
	lines := func(fn func(l string)) {
		for _, text := range texts {
			for _, l := range strings.Split(text, "\n") {
				if t := strings.TrimSpace(l); !strings.HasPrefix(t, "//") && !strings.HasPrefix(t, "#") {
					fn(l)
				}
			}
		}
	}
	compared := map[string]bool{}
	lines(func(l string) {
		for _, m := range emptyCheck.FindAllStringSubmatch(l, -1) {
			compared[m[1]] = true
		}
	})
	lines(func(l string) {
		for _, m := range bareRead.FindAllStringSubmatch(l, -1) {
			if compared[m[1]] {
				out = append(out, m[0])
			}
		}
	})
	return out
}

// The sources are read and not a rendered script: a part that only some configuration turns on is looked at too.
func TestNoVariableOfTheScriptIsComparedWithNull(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 20 {
		t.Fatalf("the sources: %d, %v", len(files), err)
	}
	var texts []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name) //nolint:gosec // a source file of this package
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range nullChecksIn(string(b)) {
			t.Errorf("%s: %s is decided when it is written: a $var is never null", name, m)
		}
		texts = append(texts, string(b))
	}
	for _, m := range bareReadsIn(texts...) {
		t.Errorf("%s and the variable is compared with \"\": a value that is missing is 0 there", m)
	}
}

// The check finds what it is for, and leaves the right forms alone.
func TestTheNullCheckOfVariables(t *testing.T) {
	for _, bad := range []string{
		`if ($var(x) == $null) {`, `if ($var(x)!=$null && 1 == 1) {`, `while ($var(te) != $null && $var(tj) < 32) {`, `if ($null == $var(x)) {`,
		`if ($(var(x){s.select,1,|}) == $null) {`, `"\tif ($var(qc) == $null) {\n"`, `if (is_null("$var(x)")) {`,
	} {
		if len(nullChecksIn(bad)) == 0 {
			t.Errorf("not found: %s", bad)
		}
	}
	for _, good := range []string{
		`if ($sht(calls=>$var(ckey)) == $null) {`, `if ($vn(x) == $null) {`, `if ($(tls_peer_san_ip[$var(i)]) == $null) {`, `$var(x) = $null;`, `if ($var(x) == "" && $tt == $null) {`,
		`	# $var(x) == $null is never true`,
	} {
		if m := nullChecksIn(good); len(m) != 0 {
			t.Errorf("found in %s: %v", good, m)
		}
	}
}

func TestTheCheckOfValuesReadAsTheyAre(t *testing.T) {
	for _, bad := range []string{
		"\t$var(x) = $sht(t=>k);\n\tif ($var(x) == \"\") {", "\t$var(x) = $dlg_var(a);\n\t$var(y) = 1;\n\tif ($var(y) == 1 && $var(x) != \"\") {",
		"\t$var(x) = $(avp(a){s.trim});\n\tif ($var(x)==\"\") {", "b.WriteString(\"\\t$var(x) = $sht(t=>k);\\n\\tif (1) {\")\n}\nroute[B] {\nif ($var(x) == \\\"\\\") {",
	} {
		if len(bareReadsIn(bad)) != 1 {
			t.Errorf("not found: %s", bad)
		}
	}
	for _, good := range []string{
		"\t$var(x) = \"\" + $sht(t=>k);\n\tif ($var(x) == \"\") {", "\t$var(x) = $dlg_var(a) + \"_\";\n\tif ($var(x) == \"\") {", "\t$var(x) = $sht(t=>k);\n\tif ($var(x) == 0) {",
	} {
		if m := bareReadsIn(good); len(m) != 0 {
			t.Errorf("found in %s: %v", good, m)
		}
	}
}
