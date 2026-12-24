// SPDX-License-Identifier: AGPL-3.0-only

// Package console is the console of the SBC (docs/CONSOLE.md): the fixed table of commands that is all an operator gets on the host, the rules for what may be typed, and the
// protocol between the login program (cmd/osbc-console, which has no rights) and the root helper (cmd/osbc-console-helper), which checks everything again.
//
// There is no shell behind it, and no text of the operator ever becomes a command: a line is split at its spaces, its first words choose an entry of the table, and every other
// word must be of the kind the entry names. There are no quotes, no variables, no wildcards, no pipes and no files by path.
package console

import (
	"fmt"
	"strings"
)

// MaxLine is the longest line the console takes.
const MaxLine = 1024

const maxWords = 40

// Call is a command of the table with its checked arguments. An argument that was left out is not in Args; a flag that was given is "yes".
type Call struct {
	Command *Command
	Args    map[string]string
	// Confirmed says that the line ended in the word confirm.
	Confirmed bool
}

// UsageError is a line that is not a command of the table. Its text is safe to show: it repeats nothing that was typed.
type UsageError struct {
	Msg     string
	Command *Command // the command that was meant, when the first words were one
}

func (e *UsageError) Error() string { return e.Msg }

func usage(c *Command, format string, a ...any) error {
	return &UsageError{Msg: fmt.Sprintf(format, a...), Command: c}
}

// Split cuts a line into its words. Only printable ASCII is taken: nothing typed here can move a cursor, end a line early or look like something else.
func Split(line string) ([]string, error) {
	if len(line) > MaxLine {
		return nil, usage(nil, "the line is longer than %d characters", MaxLine)
	}
	for i := 0; i < len(line); i++ {
		if line[i] < ' ' || line[i] > '~' {
			return nil, usage(nil, "the line has a character that no command uses")
		}
	}
	w := strings.Fields(line)
	switch {
	case len(w) == 0:
		return nil, usage(nil, "no command was given: type help")
	case len(w) > maxWords:
		return nil, usage(nil, "the line has too many words")
	}
	return w, nil
}

// Parse checks a line against the table.
func Parse(line string) (Call, error) {
	w, err := Split(line)
	if err != nil {
		return Call{}, err
	}
	return ParseWords(w)
}

// Find gives the entry of the table the words begin with, the longest one that fits, and the words after it.
func Find(words []string) (*Command, []string) {
	for n := min(len(words), maxNameWords); n > 0; n-- {
		if c := byName[strings.Join(words[:n], " ")]; c != nil {
			return c, words[n:]
		}
	}
	return nil, words
}

// ParseWords is Parse for a line that is split: the root helper checks what the login program sends with it, and trusts nothing the login program said about it.
func ParseWords(words []string) (Call, error) {
	total := 0
	for _, w := range words {
		total += len(w) + 1
		if w == "" || total > MaxLine+1 {
			return Call{}, usage(nil, "the line is not one the console takes")
		}
		for i := 0; i < len(w); i++ {
			if w[i] <= ' ' || w[i] > '~' {
				return Call{}, usage(nil, "the line has a character that no command uses")
			}
		}
	}
	c, rest := Find(words)
	if c == nil {
		return Call{}, usage(nil, "that is not a command of this console: type help")
	}
	call := Call{Command: c, Args: map[string]string{}}
	if n := len(rest); n > 0 && c.Warning != "" && rest[n-1] == "confirm" {
		call.Confirmed, rest = true, rest[:n-1]
	}
	take := func(p Param, v string) error {
		if v[0] == '-' {
			return usage(c, "the console has no options that begin with '-'. Usage: %s", c.Usage())
		}
		s, err := kinds[p.Kind].check(v)
		if err != nil {
			return usage(c, "%s: %s. Usage: %s", p.Name, err.Error(), c.Usage())
		}
		call.Args[p.Name] = s
		return nil
	}
	i := 0
	for _, p := range c.Params {
		if p.Word != "" {
			break
		}
		if i >= len(rest) {
			return Call{}, usage(c, "%s is missing. Usage: %s", p.Name, c.Usage())
		}
		if err := take(p, rest[i]); err != nil {
			return Call{}, err
		}
		i++
	}
	for i < len(rest) {
		p := c.option(rest[i])
		if p == nil {
			return Call{}, usage(c, "there is a word this command does not take. Usage: %s", c.Usage())
		}
		if _, twice := call.Args[p.Name]; twice {
			return Call{}, usage(c, "%s is there twice", p.Word)
		}
		i++
		if p.Kind == "" {
			call.Args[p.Name] = "yes"
			continue
		}
		if i >= len(rest) {
			return Call{}, usage(c, "%s needs a value. Usage: %s", p.Word, c.Usage())
		}
		if err := take(*p, rest[i]); err != nil {
			return Call{}, err
		}
		i++
	}
	if c.Check != nil {
		if err := c.Check(call.Args); err != nil {
			return Call{}, usage(c, "%s", err.Error())
		}
	}
	return call, nil
}

// Words is the line again, from what was checked: what the audit log shows. It is not what was typed, but means the same.
func (c Call) Words() string {
	var b strings.Builder
	b.WriteString(c.Command.Name)
	for _, p := range c.Command.Params {
		v, ok := c.Args[p.Name]
		if !ok {
			continue
		}
		if p.Word != "" {
			b.WriteString(" " + p.Word)
		}
		if p.Kind != "" {
			b.WriteString(" " + v)
		}
	}
	return b.String()
}
