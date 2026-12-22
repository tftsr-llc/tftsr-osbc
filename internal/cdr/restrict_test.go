// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"errors"
	"testing"
)

// M3: the service asks the control socket for two things only, so that a fault in it cannot run any other command.
func TestTheServiceAsksTheControlSocketForTwoCommandsOnly(t *testing.T) {
	var asked [][]any
	inner := func(method string, args ...any) ([]any, error) {
		asked = append(asked, append([]any{method}, args...))
		return nil, nil
	}
	r := Restrict(inner)
	id := "0123456789abcdef01234567"
	for name, call := range map[string][]any{
		"dump":   {"htable.dump", "cdrq"},
		"delete": {"htable.delete", "cdrq", id},
	} {
		if _, err := r(call[0].(string), call[1:]...); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(asked) != 2 {
		t.Fatalf("%v", asked)
	}
	for name, call := range map[string][]any{
		"another method":      {"core.shmmem"},
		"stop":                {"core.kill"},
		"another table":       {"htable.dump", "calls"},
		"dump with no table":  {"htable.dump"},
		"dump with more":      {"htable.dump", "cdrq", "x"},
		"delete in another":   {"htable.delete", "calls", id},
		"delete a bad name":   {"htable.delete", "cdrq", "../x"},
		"delete a long name":  {"htable.delete", "cdrq", id + id + id},
		"delete a number":     {"htable.delete", "cdrq", 5},
		"delete nothing":      {"htable.delete", "cdrq"},
		"set":                 {"htable.sets", "cdrq", id, "x"},
		"reload":              {"htable.reload", "cdrq"},
		"flush":               {"htable.flush", "cdrq"},
		"a dialog list":       {"dlg.list"},
		"a method that looks": {"htable.dump ", "cdrq"},
	} {
		n := len(asked)
		_, err := r(call[0].(string), call[1:]...)
		if !errors.Is(err, ErrNotAllowed) || len(asked) != n {
			t.Errorf("%s was not refused: %v", name, err)
		}
	}
}
