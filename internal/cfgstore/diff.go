// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"fmt"
	"strings"
)

const (
	diffContext = 3
	// maxDiffCells bounds the work of the line comparison (lines of one text times lines of the other); beyond it the diff shows the
	// whole old text removed and the whole new one added.
	maxDiffCells = 4_000_000
)

type edit struct {
	op   byte // ' ', '-' or '+'
	text string
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// script returns the lines of both texts as an edit script (a longest-common-subsequence comparison).
func script(a, b []string) []edit {
	if len(a)*len(b) > maxDiffCells {
		out := make([]edit, 0, len(a)+len(b))
		for _, l := range a {
			out = append(out, edit{'-', l})
		}
		for _, l := range b {
			out = append(out, edit{'+', l})
		}
		return out
	}
	// lcs[i][j] is the length of the common subsequence of a[i:] and b[j:]
	lcs := make([][]int32, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int32, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []edit
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			out = append(out, edit{' ', a[i]})
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, edit{'-', a[i]})
			i++
		default:
			out = append(out, edit{'+', b[j]})
			j++
		}
	}
	for ; i < len(a); i++ {
		out = append(out, edit{'-', a[i]})
	}
	for ; j < len(b); j++ {
		out = append(out, edit{'+', b[j]})
	}
	return out
}

// unifiedDiff compares two texts line by line and shows the differences with three lines of context in hunks: "@@ -old,count +new,count
// @@" and then the lines, each starting with a space, '-' or '+'. Two equal texts give the empty string.
func unifiedDiff(a, b string) string {
	ops := script(splitLines(a), splitLines(b))
	var changed []int
	for i, e := range ops {
		if e.op != ' ' {
			changed = append(changed, i)
		}
	}
	if len(changed) == 0 {
		return ""
	}
	// line numbers of each op in the old and the new text
	oldAt, newAt := make([]int, len(ops)+1), make([]int, len(ops)+1)
	o, n := 1, 1
	for i, e := range ops {
		oldAt[i], newAt[i] = o, n
		if e.op != '+' {
			o++
		}
		if e.op != '-' {
			n++
		}
	}
	oldAt[len(ops)], newAt[len(ops)] = o, n
	var out strings.Builder
	for k := 0; k < len(changed); {
		start := changed[k] - diffContext
		if start < 0 {
			start = 0
		}
		end := changed[k]
		for k < len(changed) && changed[k] <= end+2*diffContext {
			end = changed[k]
			k++
		}
		end += diffContext
		if end >= len(ops) {
			end = len(ops) - 1
		}
		oc, nc := 0, 0
		for i := start; i <= end; i++ {
			if ops[i].op != '+' {
				oc++
			}
			if ops[i].op != '-' {
				nc++
			}
		}
		os, ns := oldAt[start], newAt[start]
		if oc == 0 {
			os--
		}
		if nc == 0 {
			ns--
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", os, oc, ns, nc)
		for i := start; i <= end; i++ {
			out.WriteByte(ops[i].op)
			out.WriteString(ops[i].text)
			out.WriteByte('\n')
		}
	}
	return out.String()
}
