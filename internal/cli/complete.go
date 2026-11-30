// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
	"github.com/tftsr-llc/tftsr-osbc/internal/configdoc"
)

// roleNames are the roles `user create`, `user role` and `token create` take.
var roleNames = []string{string(auth.RoleViewer), string(auth.RoleOperator), string(auth.RoleAuditor), string(auth.RoleAdmin)}

// plainKey is what a name of the document may be to be offered: it is a path step as typed, so no dots, brackets, spaces or controls.
var plainKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Complete offers what the word at the end of before may become: the next word of a command, a role, an option of config import and export,
// or (in the configuration mode) a step of a path into the document being edited. It returns where that word starts (a count of characters)
// and the whole words offered, which the Editor puts in place of it. Nothing that is not plain text is offered: the names come from the
// server's document.
func (s *Shell) Complete(before string) (int, []string) {
	parts := strings.Split(before, " ")
	cur := parts[len(parts)-1]
	var prev []string
	for _, p := range parts[:len(parts)-1] {
		if p != "" {
			prev = append(prev, p)
		}
	}
	start := utf8.RuneCountInString(before) - utf8.RuneCountInString(cur)
	lc := strings.ToLower(cur)
	cmds := s.commands()

	// the next word of a command
	words := map[string]bool{}
	for _, c := range cmds {
		if len(prev) < len(c.words) && wordsStartWith(c.words, prev) && strings.HasPrefix(c.words[len(prev)], lc) {
			words[c.words[len(prev)]] = true
		}
	}
	if len(words) > 0 {
		return start, keys(words)
	}

	// the arguments of the command the words before name
	var best *command
	for i := range cmds {
		c := &cmds[i]
		if len(prev) >= len(c.words) && wordsStartWith(c.words, prev[:len(c.words)]) && (best == nil || len(c.words) > len(best.words)) {
			best = c
		}
	}
	if best == nil {
		return start, nil
	}
	args := prev[len(best.words):]
	switch name := strings.Join(best.words, " "); name {
	case "user create", "user role", "token create":
		if len(args) == 1 {
			return start, withPrefix(roleNames, cur)
		}
	case "commit":
		if len(args) == 0 && strings.HasPrefix("confirm", lc) {
			return start, []string{"confirm"}
		}
	case "config import":
		if len(args) >= 1 {
			return start, withPrefix(unused([]string{"dry-run", "host-bound"}, args[1:]), cur)
		}
	case "config export":
		if len(args) >= 1 {
			return completeExport(args[1:], cur, start)
		}
	case "show", "set", "unset", "append":
		if s.cfg != nil && len(args) == 0 {
			return start, pathCandidates(s.cfg.doc, cur)
		}
	}
	return start, nil
}

// wordsStartWith says whether each typed word is the start of the word of the command in its place (a word may be shortened).
func wordsStartWith(words, typed []string) bool {
	for i, t := range typed {
		if i >= len(words) || !strings.HasPrefix(words[i], strings.ToLower(t)) {
			return false
		}
	}
	return true
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func withPrefix(list []string, p string) []string {
	var out []string
	for _, x := range list {
		if strings.HasPrefix(x, strings.ToLower(p)) {
			out = append(out, x)
		}
	}
	return out
}

// unused are the options of list that are not among the words given.
func unused(list, given []string) []string {
	var out []string
	for _, o := range list {
		used := false
		for _, g := range given {
			if strings.EqualFold(g, o) {
				used = true
			}
		}
		if !used {
			out = append(out, o)
		}
	}
	return out
}

// completeExport completes what follows the file of `config export FILE [running|candidate] [SECTIONS]`: the source, and the sections as a
// comma list that goes on from its last section.
func completeExport(given []string, cur string, start int) (int, []string) {
	usedSource, usedSections := false, false
	for _, g := range given {
		switch strings.ToLower(g) {
		case "running", "candidate":
			usedSource = true
		default:
			usedSections = true
		}
	}
	var out []string
	if !usedSource {
		out = append(out, withPrefix([]string{"running", "candidate"}, cur)...)
	}
	if !usedSections {
		head, tail := "", cur
		var have []string
		if i := strings.LastIndex(cur, ","); i >= 0 {
			head, tail = cur[:i+1], cur[i+1:]
			have = strings.Split(cur[:i], ",")
		}
		for _, sec := range unused(configdoc.Sections, have) {
			if strings.HasPrefix(sec, tail) {
				out = append(out, head+sec)
			}
		}
	}
	return start, out
}

// pathCandidates are the paths into doc that cur can go on to: the keys of an object, with a dot after one that holds an object and a bracket
// after one that holds a list; and inside a bracket, the indexes and the names of the elements.
func pathCandidates(doc map[string]any, cur string) []string {
	d := strings.LastIndexByte(cur, '.')
	prefix, part := cur[:d+1], cur[d+1:]
	var node any = doc
	if d >= 0 {
		v, err := Get(doc, cur[:d])
		if err != nil {
			return nil
		}
		node = v
	}
	m, ok := node.(map[string]any)
	if !ok {
		return nil
	}
	var out []string
	if i := strings.IndexByte(part, '['); i >= 0 {
		key, inside := part[:i], part[i+1:]
		arr, ok := m[key].([]any)
		if !ok {
			return nil
		}
		base := prefix + key + "["
		for n, el := range arr {
			items := []string{fmt.Sprintf("%d]", n)}
			if em, ok := el.(map[string]any); ok {
				if name, ok := em["name"].(string); ok && plainKey.MatchString(name) {
					items = append(items, "name="+name+"]")
				}
			}
			for _, it := range items {
				if strings.HasPrefix(it, inside) {
					out = append(out, base+it)
				}
			}
		}
		return out
	}
	for k, v := range m {
		if !plainKey.MatchString(k) || !strings.HasPrefix(k, part) {
			continue
		}
		switch v.(type) {
		case map[string]any:
			k += "."
		case []any:
			k += "["
		}
		out = append(out, prefix+k)
	}
	sort.Strings(out)
	return out
}
