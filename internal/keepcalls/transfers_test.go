// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"errors"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// The transfers that are expected are written for a kill from what the service says of its table: its text tables are never written for that (db_text.dump writes
// them all, and the dialog module's copy of the tables of the calls with them).
func TestTheExpectedTransfersAreWrittenForAKill(t *testing.T) {
	f := newFixture(t)
	entry := func(name string, value any) binrpc.Struct {
		return binrpc.Struct{{Name: "name", Value: name}, {Name: "value", Value: value}, {Name: "flags", Value: int64(0)}}
	}
	rpc := func(method string, args ...any) ([]any, error) {
		if method != "htable.dump" || len(args) != 1 || args[0] != ExpectTable {
			t.Errorf("%s %v", method, args)
		}
		return []any{
			binrpc.Struct{{Name: "entry", Value: int64(1)}, {Name: "size", Value: int64(2)}, {Name: "slot", Value: []any{entry("c|g:a|n:100", "1999999999/1|-|5;."), entry("p|192.0.2.1|x", int64(2))}}},
		}, nil
	}
	if err := f.KeepTransfers(rpc); err != nil {
		t.Fatal(err)
	}
	tb, err := parseTable([]byte(f.get(ExpectTable)))
	if err != nil || tb.bad != 0 || tb.cut || len(tb.rows) != 2 {
		t.Fatalf("%v %q", err, f.get(ExpectTable))
	}
	if r := tb.rows[0]; r[1] != "c|g:a|n:100" || r[3] != "0" || r[4] != "1999999999/1|-|5;." {
		t.Errorf("%q", r)
	}
	if r := tb.rows[1]; r[3] != "1" || r[4] != "2" {
		t.Errorf("%q", r)
	}
	before := f.get(ExpectTable)
	if err := f.KeepTransfers(func(string, ...any) ([]any, error) { return nil, errors.New("down") }); err == nil || f.get(ExpectTable) != before {
		t.Error("a service that does not answer took the table away")
	}
}
