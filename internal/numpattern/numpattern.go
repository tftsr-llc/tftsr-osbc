// SPDX-License-Identifier: AGPL-3.0-only

// Package numpattern is the patterns telephone numbers are matched with. A number is a string of digits, and a pattern matches the whole of it:
//
//	0 to 9   that digit
//	x        any digit
//	[...]    one of the digits listed, singly or as ranges: [135], [2-9], [0-24-9]
//	*        at the end only: any digits, none included ("*" alone is any number)
//
// The rendered configuration tests with the expression of Regexp; Match is the reference it is checked against.
package numpattern

import (
	"errors"
	"fmt"
	"math/bits"
	"strings"
)

// MaxLength is the longest pattern as written.
const MaxLength = 64

const anyDigit = digits(1<<10 - 1)

// digits is a set of digits, one bit for each.
type digits uint16

// Pattern is a parsed pattern: a set of digits for each position, and whether more digits may follow.
type Pattern struct {
	at   []digits
	more bool
}

// ErrSyntax is what a pattern that cannot be read is refused with.
var ErrSyntax = errors.New("not a number pattern")

// Parse reads a pattern.
func Parse(s string) (Pattern, error) {
	var p Pattern
	if s == "" || len(s) > MaxLength {
		return p, fmt.Errorf("%w: it must be 1 to %d characters", ErrSyntax, MaxLength)
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case isDigit(c):
			p.at = append(p.at, 1<<(c-'0'))
		case c == 'x':
			p.at = append(p.at, anyDigit)
		case c == '*' && i == len(s)-1:
			p.more = true
		case c == '[':
			list, _, ok := strings.Cut(s[i+1:], "]")
			set, err := parseSet(list)
			if !ok || err != nil {
				return Pattern{}, fmt.Errorf("%w: a list of digits in brackets is digits and ranges, as [135] or [2-9]", ErrSyntax)
			}
			p.at = append(p.at, set)
			i += len(list) + 1
		default:
			return Pattern{}, fmt.Errorf("%w: it takes digits, x, [...] and a * at the end", ErrSyntax)
		}
	}
	return p, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func parseSet(list string) (digits, error) {
	var set digits
	for i := 0; i < len(list); i++ {
		from := list[i]
		to := from
		if i+2 < len(list) && list[i+1] == '-' {
			to = list[i+2]
			i += 2
		}
		if !isDigit(from) || !isDigit(to) || from > to {
			return 0, ErrSyntax
		}
		for c := from; c <= to; c++ {
			set |= 1 << (c - '0')
		}
	}
	if set == 0 {
		return 0, ErrSyntax
	}
	return set, nil
}

func (d digits) has(c byte) bool { return isDigit(c) && d&(1<<(c-'0')) != 0 }

// Match says whether the number is one of the pattern's.
func (p Pattern) Match(n string) bool {
	if n == "" || len(n) < len(p.at) || (!p.more && len(n) != len(p.at)) {
		return false
	}
	for i := range len(n) {
		set := anyDigit
		if i < len(p.at) {
			set = p.at[i]
		}
		if !set.has(n[i]) {
			return false
		}
	}
	return true
}

// Regexp is the pattern as an extended regular expression, made of digits, brackets and the anchors alone.
func (p Pattern) Regexp() string {
	var b strings.Builder
	b.WriteByte('^')
	for _, set := range p.at {
		if bits.OnesCount16(uint16(set)) == 1 {
			fmt.Fprintf(&b, "%d", bits.TrailingZeros16(uint16(set)))
			continue
		}
		b.WriteByte('[')
		for c := byte('0'); c <= '9'; c++ {
			if set.has(c) {
				b.WriteByte(c)
			}
		}
		b.WriteByte(']')
	}
	switch {
	case len(p.at) == 0 && !p.more:
		return "^$" // not a parsed pattern: it takes no number
	case len(p.at) == 0:
		b.WriteString("[0-9]+") // a number has a digit at least
	case p.more:
		b.WriteString("[0-9]*")
	}
	b.WriteByte('$')
	return b.String()
}

// Covers says whether every number of q is one of p's.
func (p Pattern) Covers(q Pattern) bool {
	if !p.more && (q.more || len(q.at) != len(p.at)) {
		return false
	}
	if max(1, len(q.at)) < len(p.at) { // the shortest number of q is too short for p
		return false
	}
	for i, set := range p.at {
		of := anyDigit // beyond what q writes, under its *
		if i < len(q.at) {
			of = q.at[i]
		}
		if of&^set != 0 {
			return false
		}
	}
	return true
}

// Names says whether the pattern is written for numbers that begin with these digits: at each of those positions it takes that digit and no other.
func (p Pattern) Names(start string) bool {
	if len(p.at) < len(start) {
		return false
	}
	for i := range len(start) {
		if !isDigit(start[i]) || p.at[i] != 1<<(start[i]-'0') {
			return false
		}
	}
	return true
}
