// SPDX-License-Identifier: AGPL-3.0-only

package numpattern

import (
	"errors"
	"fmt"
)

// Limits of an edit: a number is at most MaxNumber digits before and after it.
const (
	MaxRemove    = 32
	MaxAdd       = 16
	MaxNumber    = 32
	errNoEditMsg = "an edit must remove or add digits"
)

// Edit changes a number: it removes digits from the left and from the right, then adds digits in front and behind. It is the reference of what the
// rendered script does to a number.
type Edit struct {
	RemoveLeft  int
	RemoveRight int
	Prefix      string
	Suffix      string
}

// Validate says whether the edit is one the SBC accepts.
func (e Edit) Validate() error {
	switch {
	case e.RemoveLeft < 0 || e.RemoveLeft > MaxRemove || e.RemoveRight < 0 || e.RemoveRight > MaxRemove:
		return fmt.Errorf("it can remove 0 to %d digits from each end", MaxRemove)
	case len(e.Prefix) > MaxAdd || len(e.Suffix) > MaxAdd:
		return fmt.Errorf("it can add 1 to %d digits at each end", MaxAdd)
	case !digitsOnly(e.Prefix) || !digitsOnly(e.Suffix):
		return errors.New("the digits it adds must be digits")
	case e.RemoveLeft == 0 && e.RemoveRight == 0 && e.Prefix == "" && e.Suffix == "":
		return errors.New(errNoEditMsg)
	}
	return nil
}

func digitsOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// Apply edits a number of digits. It reports false, and the number is to be left as it is, when the number is not digits, when the edit would
// remove all of it, or when the result is longer than MaxNumber.
func (e Edit) Apply(n string) (string, bool) {
	if n == "" || len(n) > MaxNumber || !digitsOnly(n) || e.RemoveLeft+e.RemoveRight >= len(n) {
		return "", false
	}
	out := e.Prefix + n[e.RemoveLeft:len(n)-e.RemoveRight] + e.Suffix
	if len(out) > MaxNumber {
		return "", false
	}
	return out, true
}

// MinLen is the length of the shortest number the pattern takes.
func (p Pattern) MinLen() int { return len(p.at) }

// CanYield says whether the edit can turn a number the pattern takes into exactly target (digits).
func (p Pattern) CanYield(e Edit, target string) bool {
	lp, ls := len(e.Prefix), len(e.Suffix)
	if len(target) < lp+ls+1 || target[:lp] != e.Prefix || target[len(target)-ls:] != e.Suffix {
		return false
	}
	kept := target[lp : len(target)-ls]
	n := e.RemoveLeft + len(kept) + e.RemoveRight
	if n > MaxNumber || (n != len(p.at) && (!p.more || n < len(p.at))) {
		return false
	}
	for i, set := range p.at {
		if i >= e.RemoveLeft && i < e.RemoveLeft+len(kept) && !set.has(kept[i-e.RemoveLeft]) {
			return false
		}
	}
	return true
}
