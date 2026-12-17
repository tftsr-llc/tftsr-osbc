// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"errors"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

func dlg(callid string, state int64, ftag, ttag string, vars ...binrpc.Member) binrpc.Struct {
	return binrpc.Struct{
		{Name: "h_entry", Value: int64(1)}, {Name: "h_id", Value: int64(7)},
		{Name: "callid", Value: callid}, {Name: "state", Value: state},
		{Name: "from_uri", Value: "sip:+15551230001@carrier.example"}, {Name: "to_uri", Value: "sip:911@psap.example"},
		{Name: "caller", Value: binrpc.Struct{{Name: "tag", Value: ftag}}},
		{Name: "callee", Value: binrpc.Struct{{Name: "tag", Value: ttag}}},
		{Name: "variables", Value: binrpc.Struct(vars)},
	}
}

func rpcOf(vals ...any) binrpc.RPC {
	return func(method string, args ...any) ([]any, error) {
		if method != "dlg.dlg_list" {
			return nil, errors.New("unexpected " + method)
		}
		return vals, nil
	}
}

func TestLookupGivesTheTagsTheUrisAndTheNENAIdentifiers(t *testing.T) {
	d := dlg("c-1", 4, "ft", "tt",
		binrpc.Member{Name: "item", Value: binrpc.Struct{{Name: "i3c", Value: "urn:emergency:uid:callid:a:p"}}},
		binrpc.Member{Name: "item", Value: binrpc.Struct{{Name: "i3i", Value: "urn:emergency:uid:incidentid:b:p"}}})
	r, err := Lookup(rpcOf(d), "c-1")
	if err != nil {
		t.Fatal(err)
	}
	if r.CallID != "c-1" || r.FromTag != "ft" || r.ToTag != "tt" || r.Caller != "sip:+15551230001@carrier.example" || r.Callee != "sip:911@psap.example" {
		t.Fatalf("%+v", r)
	}
	if r.NENACall != "urn:emergency:uid:callid:a:p" || r.Incident != "urn:emergency:uid:incidentid:b:p" {
		t.Fatalf("NENA ids: %+v", r)
	}
	if !r.Emergency {
		t.Fatal("a call with NENA identifiers is an emergency call")
	}
}

func TestLookupRefusesACallThatIsNotAnsweredOrNotThere(t *testing.T) {
	if _, err := Lookup(rpcOf(dlg("c-1", 2, "ft", "")), "c-1"); err == nil {
		t.Fatal("a call that has not been answered cannot be recorded")
	}
	if _, err := Lookup(rpcOf(), "c-1"); !errors.Is(err, ErrNoCall) {
		t.Fatalf("no dialog: %v", err)
	}
	if _, err := Lookup(rpcOf(dlg("other", 4, "a", "b")), "c-1"); !errors.Is(err, ErrNoCall) {
		t.Fatalf("a dialog of another call: %v", err)
	}
	if _, err := Lookup(func(string, ...any) ([]any, error) { return nil, errors.New("down") }, "c-1"); err == nil {
		t.Fatal("an unreachable service was accepted")
	}
}

func TestLookupRefusesAnAmbiguousCall(t *testing.T) {
	// two answered dialogs under one Call-ID: which one is meant is not known
	if _, err := Lookup(rpcOf(dlg("c-1", 4, "a", "b"), dlg("c-1", 4, "c", "d")), "c-1"); err == nil {
		t.Fatal("two answered dialogs of one Call-ID were taken as one call")
	}
}

func TestLookupChecksTheCallIDItIsGiven(t *testing.T) {
	for _, id := range []string{"", "a b", "a\r\nb", string(make([]byte, 300))} {
		if _, err := Lookup(rpcOf(), id); err == nil || errors.Is(err, ErrNoCall) {
			t.Errorf("%q: %v", id, err)
		}
	}
}
