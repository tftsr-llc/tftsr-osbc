// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

func TestOnlyOldUnansweredDialogsWithoutATransactionAreRemoved(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	var asked []string
	var tmFails bool
	dialogs := []struct {
		call       string
		state, age int64
	}{{"orphan@x", 2, 120}, {"early@x", 1, 120}, {"ringing@x", 2, 120}, {"new@x", 2, 5}, {"answered@x", 4, 120}, {"ended@x", 5, 120}}
	entry := func(i int) binrpc.Struct {
		d := dialogs[i]
		return binrpc.Struct{{Name: "h_entry", Value: int64(1)}, {Name: "h_id", Value: int64(i)}, {Name: "call-id", Value: d.call}, {Name: "from_tag", Value: "f"},
			{Name: "state", Value: d.state}, {Name: "init_ts", Value: now.Unix() - d.age},
			{Name: "variables", Value: binrpc.Struct{{Value: binrpc.Struct{{Name: "ckey", Value: "k" + d.call}}}}}}
	}
	rpc := func(method string, args ...any) ([]any, error) {
		switch method {
		case "dlg.briefing":
			var out []any
			for i := range dialogs {
				out = append(out, entry(i))
			}
			return out, nil
		case "tm.list":
			if tmFails {
				return nil, errors.New("too long")
			}
			return []any{binrpc.Struct{{Name: "callid", Value: "Call-ID: ringing@x\r\n"}}}, nil
		case "dlg.dlg_list":
			var out []any
			for i, d := range dialogs {
				if d.call == args[0] {
					out = append(out, entry(i))
				}
			}
			return out, nil
		case "htable.sets":
			asked = append(asked, fmt.Sprint(args...))
			return nil, nil
		}
		return nil, errors.New("no " + method)
	}
	tmFails = true
	if removed, err := RemoveOrphans(rpc, now, OrphanAge); err == nil || len(removed) != 0 || len(asked) != 0 {
		t.Fatalf("without the transactions: %v %v %q", removed, err, asked)
	}
	tmFails = false
	removed, err := RemoveOrphans(rpc, now, OrphanAge)
	if err != nil || !slices.Equal(removed, []string{"orphan@x", "early@x"}) {
		t.Fatalf("%v %v", removed, err)
	}
	if want := []string{"orph1:0korphan@x|f|orphan@x", "orph1:1kearly@x|f|early@x"}; !slices.Equal(asked, want) {
		t.Errorf("%q", asked)
	}
}

// The header of a transaction's Call-ID is read whatever way its name is written; splitting is at the first colon.
func TestTheCallIDsOfTransactionsAreReadInAnyForm(t *testing.T) {
	rpc := func(string, ...any) ([]any, error) {
		var out []any
		for _, line := range []string{"Call-ID: a@h\r\n", "Call-Id:b:1@h\r\n", "call-id : c@h", "i: d@h\r\n", "I :e@h"} {
			out = append(out, binrpc.Struct{{Name: "callid", Value: line}})
		}
		return out, nil
	}
	got, err := transactionCallIDs(rpc)
	if err != nil || len(got) != 5 || !got["a@h"] || !got["b:1@h"] || !got["c@h"] || !got["d@h"] || !got["e@h"] {
		t.Errorf("%v %v", got, err)
	}
}

// Asked for by name (calls end), a dialog is removed only when it is as old as the sweep requires and has no transaction.
func TestOneOrphanIsRemovedOnlyWhenOldAndWithoutATransaction(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	for name, c := range map[string]struct {
		age  int64
		tm   string
		want bool
	}{"old, no transaction": {120, "other@x", true}, "young": {5, "other@x", false}, "has a transaction": {120, "a@x", false}} {
		asked := 0
		rpc := func(method string, _ ...any) ([]any, error) {
			switch method {
			case "dlg.dlg_list":
				return []any{binrpc.Struct{{Name: "h_entry", Value: int64(1)}, {Name: "h_id", Value: int64(2)}, {Name: "state", Value: int64(2)}, {Name: "init_ts", Value: now.Unix() - c.age}}}, nil
			case "tm.list":
				return []any{binrpc.Struct{{Name: "callid", Value: "Call-ID: " + c.tm}}}, nil
			case "htable.sets":
				asked++
				return nil, nil
			}
			return nil, errors.New("no " + method)
		}
		err := RemoveOrphan(rpc, Dialog{Entry: 1, ID: 2, CallID: "a@x"}, now)
		if (err == nil) != c.want || (asked == 1) != c.want || (!c.want && !errors.Is(err, ErrNotOrphan)) {
			t.Errorf("%s: %v, asked %d", name, err, asked)
		}
	}
}
