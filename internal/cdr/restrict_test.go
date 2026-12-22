// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"errors"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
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
		"dump":   {"htable.dump", "cdrq0"},
		"delete": {"htable.delete", "cdrqf", id},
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
		"the old table":       {"htable.dump", "cdrq"},
		"a shard that is not": {"htable.dump", "cdrqg"},
		"a longer name":       {"htable.dump", "cdrq00"},
		"dump with no table":  {"htable.dump"},
		"dump with more":      {"htable.dump", "cdrq1", "x"},
		"delete in another":   {"htable.delete", "calls", id},
		"delete a bad name":   {"htable.delete", "cdrq1", "../x"},
		"delete a long name":  {"htable.delete", "cdrq1", id + id + id},
		"delete a number":     {"htable.delete", "cdrq1", 5},
		"delete nothing":      {"htable.delete", "cdrq1"},
		"set":                 {"htable.sets", "cdrq1", id, "x"},
		"reload":              {"htable.reload", "cdrq1"},
		"flush":               {"htable.flush", "cdrq1"},
		"a dialog list":       {"dlg.list"},
		"a method that looks": {"htable.dump ", "cdrq1"},
	} {
		n := len(asked)
		_, err := r(call[0].(string), call[1:]...)
		if !errors.Is(err, ErrNotAllowed) || len(asked) != n {
			t.Errorf("%s was not refused: %v", name, err)
		}
	}
}

// Each table is dumped on its own, and every table of the queue is taken in a step; the first one taken moves on by one at each step.
func TestTheQueueIsTakenOneTableAtATimeAndNoneWaitsForEver(t *testing.T) {
	var dumped []string
	byTable := map[string]map[string]string{}
	for i := 0; i < Shards; i++ {
		byTable[QueueTable(i)] = map[string]string{}
	}
	a := rec(1)
	byTable["cdrq9"][a.ID] = queueValue(map[string]string{"id": a.ID})
	rpc := func(m string, args ...any) ([]any, error) {
		tab := args[0].(string)
		if m == "htable.dump" {
			dumped = append(dumped, tab)
			var items []any
			for k, v := range byTable[tab] {
				items = append(items, binrpc.Struct{{Name: "name", Value: k}, {Name: "value", Value: v}})
			}
			return []any{binrpc.Struct{{Name: "slot", Value: binrpc.Struct{{Name: "", Value: items}}}}}, nil
		}
		delete(byTable[tab], args[1].(string))
		return nil, nil
	}
	d := &Drainer{RPC: Restrict(rpc), Store: openT(t, Options{})}
	res, err := d.Step()
	if err != nil || res.Written != 1 || len(dumped) != Shards {
		t.Fatalf("%+v %v, %d dumps", res, err, len(dumped))
	}
	seen := map[string]bool{}
	for _, n := range dumped {
		seen[n] = true
	}
	if len(seen) != Shards || dumped[0] != "cdrq0" {
		t.Fatalf("%v", dumped)
	}
	dumped = nil
	if _, err := d.Step(); err != nil || dumped[0] != "cdrq1" {
		t.Fatalf("the second step starts at %v: %v", dumped[0], err)
	}
}
