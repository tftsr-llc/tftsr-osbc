// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"errors"
	"os"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

type fakeTable struct {
	entries map[string]string
	deleted []string
	dumpErr error
	delErr  error
}

func (f *fakeTable) rpc(method string, args ...any) ([]any, error) {
	switch method {
	case "htable.dump":
		if f.dumpErr != nil {
			return nil, f.dumpErr
		}
		var items []any
		for k, v := range f.entries {
			items = append(items, binrpc.Struct{{Name: "name", Value: k}, {Name: "value", Value: v}})
		}
		return []any{binrpc.Struct{{Name: "slot", Value: binrpc.Struct{{Name: "", Value: items}}}}}, nil
	case "htable.delete":
		if f.delErr != nil {
			return nil, f.delErr
		}
		k := args[1].(string)
		f.deleted = append(f.deleted, k)
		delete(f.entries, k)
		return nil, nil
	}
	return nil, errors.New("unexpected " + method)
}

func TestDrainWritesThenDeletes(t *testing.T) {
	s := openT(t, Options{})
	a, b := rec(1), rec(2)
	f := &fakeTable{entries: map[string]string{
		a.ID: queueValue(map[string]string{"id": a.ID}),
		b.ID: queueValue(map[string]string{"id": b.ID, "cause": "failed", "status": "486", "ta": "-"}),
	}}
	d := &Drainer{RPC: f.rpc, Store: s}
	res, err := d.Step()
	if err != nil || res.Written != 2 || res.Bad != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if len(f.entries) != 0 || len(f.deleted) != 2 {
		t.Fatalf("the queue was not emptied: %v", f.entries)
	}
	if p, _ := s.Query(Filter{}, "", 10); len(p.Records) != 2 {
		t.Fatalf("%d stored", len(p.Records))
	}
}

func TestDrainKeepsTheQueueWhenTheStoreFails(t *testing.T) {
	s := openT(t, Options{})
	s.Close()
	s.o.Dir = "/proc/nonexistent/cdr" // cannot be opened for writing
	f := &fakeTable{entries: map[string]string{rec(1).ID: queueValue(map[string]string{"id": rec(1).ID})}}
	d := &Drainer{RPC: f.rpc, Store: s}
	res, err := d.Step()
	if err == nil || !res.StoreFailed {
		t.Fatalf("%+v %v", res, err)
	}
	if len(f.deleted) != 0 || len(f.entries) != 1 {
		t.Fatal("an entry was removed from the queue before it was written")
	}
	// the store works again: the entry is taken, once
	s.o.Dir = t.TempDir()
	if res, err := d.Step(); err != nil || res.Written != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestDrainDropsWhatItCannotParseAndSaysSo(t *testing.T) {
	s := openT(t, Options{})
	good := rec(5)
	f := &fakeTable{entries: map[string]string{
		good.ID:                    queueValue(map[string]string{"id": good.ID}),
		"junk":                     "v1 not a record",
		"000000000000000000000abc": queueValue(map[string]string{"id": "000000000000000000000def"}), // the key is not the record's own id
		"x":                        string(make([]byte, 5000)),
	}}
	d := &Drainer{RPC: f.rpc, Store: s}
	res, err := d.Step()
	if err != nil || res.Written != 1 || res.Bad != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	if len(f.entries) != 0 {
		t.Fatalf("a bad entry stays in the queue for ever: %v", f.entries)
	}
}

func TestDrainBoundsAStep(t *testing.T) {
	s := openT(t, Options{})
	f := &fakeTable{entries: map[string]string{}}
	for i := 0; i < MaxDrain+50; i++ {
		r := rec(i)
		f.entries[r.ID] = queueValue(map[string]string{"id": r.ID})
	}
	d := &Drainer{RPC: f.rpc, Store: s}
	res, err := d.Step()
	if err != nil || res.Written+res.Bad > MaxDrain {
		t.Fatalf("%+v %v", res, err)
	}
	if len(f.entries) == 0 {
		t.Fatal("a step took more than its bound")
	}
}

func TestDrainRPCDown(t *testing.T) {
	d := &Drainer{RPC: (&fakeTable{dumpErr: errors.New("socket gone")}).rpc, Store: openT(t, Options{})}
	if _, err := d.Step(); err == nil {
		t.Fatal("an unreachable service was not reported")
	}
}

func TestStatusFileRoundTrip(t *testing.T) {
	p := t.TempDir() + "/status.json"
	st := Status{Version: 1, Written: 5, Failing: true, FailingSince: t0, Error: "disk full"}
	if err := WriteStatus(p, st, t0); err != nil {
		t.Fatal(err)
	}
	got, err := ReadStatus(p, t0.Add(10_000_000_000))
	if err != nil || got.Written != 5 || !got.Failing {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ReadStatus(p, t0.Add(10*60*1e9)); !errors.Is(err, ErrStaleStatus) {
		t.Fatalf("an old status was taken: %v", err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
}
