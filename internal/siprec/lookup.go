// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// ErrNoCall is returned for a call the signalling service does not hold as answered.
var ErrNoCall = errors.New("siprec: no answered call has that Call-ID")

// dialogConfirmed is the state of an answered dialog (kamailio's DLG_STATE_CONFIRMED).
const dialogConfirmed = 4

func callIDOK(id string) bool {
	if id == "" || len(id) > 1024 { // the SBC takes a Call-ID of up to 1024 bytes
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// Lookup finds an answered call by its Call-ID in the signalling service and makes the request to record it: its tags and its URIs, and the NENA call and
// incident identifiers when the dialog holds them (a call with them is an emergency call).
func Lookup(rpc binrpc.RPC, callID string) (Request, error) {
	if !callIDOK(callID) {
		return Request{}, errors.New("siprec: the Call-ID is empty, too long or has characters it cannot")
	}
	values, err := rpc("dlg.dlg_list", callID)
	if err != nil {
		return Request{}, fmt.Errorf("siprec: the dialogs were not listed: %w", err)
	}
	var found []binrpc.Struct
	for _, v := range values {
		s, ok := v.(binrpc.Struct)
		if !ok || s.String("call-id") != callID || s.Int("state") != dialogConfirmed {
			continue
		}
		found = append(found, s)
	}
	switch len(found) {
	case 0:
		return Request{}, ErrNoCall
	case 1:
	default:
		return Request{}, fmt.Errorf("siprec: %d answered calls have the Call-ID: which one is meant is not known", len(found))
	}
	s := found[0]
	r := Request{CallID: callID, FromTag: s.Struct("caller").String("tag"), ToTag: s.Struct("callee").String("tag"), Caller: s.String("from_uri"), Callee: s.String("to_uri")}
	// each variable is a struct of its own, named by the variable (as the maintenance helper reads init_cseq)
	for _, m := range s.Struct("variables") {
		one, _ := m.Value.(binrpc.Struct)
		if v := one.String("i3c"); v != "" {
			r.NENACall = v
		}
		if one.String("emergency") == "1" {
			r.DialogEmergency = true // the script marked the call (a number it takes for an emergency, or the NENA marker of its source)
		}
		if v := one.String("i3i"); v != "" {
			r.Incident = v
		}
	}
	r.DialogEmergency = r.DialogEmergency || r.NENACall != "" || r.Incident != ""
	r.Emergency = r.DialogEmergency || emergencyURI(r.Callee)
	return r, nil
}

// emergencyURI says whether a URI is that of an emergency service: the number 911 or 112 (as the user part of a SIP or tel URI) or a service URN (RFC 5031).
// A call is an emergency call here when the dialog carries the NENA identifiers (i3 logging) or is addressed so: the dialog says it, never the request.
func emergencyURI(uri string) bool {
	u := strings.ToLower(strings.TrimSpace(uri))
	if u == "urn:service:sos" || strings.HasPrefix(u, "urn:service:sos.") {
		return true
	}
	for _, p := range []string{"sips:", "sip:", "tel:"} {
		if rest, ok := strings.CutPrefix(u, p); ok {
			user, _, _ := strings.Cut(rest, "@")
			user, _, _ = strings.Cut(user, ";")
			return user == "911" || user == "112"
		}
	}
	return false
}

// PendingTable is the signalling service's table of the answered calls a rule marked for recording (the script writes it when the call is answered and clears
// it when the call ends): the value is the dialog's From-tag and Call-ID, with a blank between.
const PendingTable = "recq"

// Pending is a marked call: its Call-ID and the From-tag of the conversation (a Call-ID used again by a new conversation has another).
type Pending struct {
	CallID  string `json:"call_id"`
	FromTag string `json:"from_tag"`
	// Unusable is a call that cannot be asked for as it is listed (a From-tag that is not text, or an entry that is not one of the script's): it is not recorded,
	// and must be known as such.
	Unusable bool `json:"unusable,omitempty"`
}

// maxPendingBytes bounds what a list holds: the signalling service builds the whole reply in memory.
const maxPendingBytes = 3 << 20

// pendingOf reads an entry: a From-tag, a blank, and a Call-ID, which has none (a quoted From-tag may).
func pendingOf(val string) Pending {
	i := strings.LastIndexByte(val, ' ')
	p := Pending{CallID: val[i+1:], FromTag: val[:max(i, 0)]}
	if !callIDOK(p.CallID) || !fieldOK(p.FromTag) || !utf8.ValidString(p.FromTag) {
		p.Unusable = true
		p.CallID, p.FromTag = clean(p.CallID), clean(p.FromTag)
	}
	return p
}

// PendingCalls reads that table and nothing else: the tag and the Call-ID of each entry, once each, at most maxPending of them.
func PendingCalls(rpc binrpc.RPC) ([]Pending, error) {
	values, err := rpc("htable.dump", PendingTable)
	if err != nil {
		return nil, fmt.Errorf("siprec: the marked calls were not listed: %w", err)
	}
	seen := map[string]bool{}
	var out []Pending
	size := 0
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 8 || len(out) >= maxPending || size > maxPendingBytes {
			return
		}
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e, depth+1)
			}
		case binrpc.Struct:
			if val, ok := entryValue(x); ok {
				if p := pendingOf(val); p.CallID != "" && !seen[val] {
					seen[val] = true
					out = append(out, p)
					size += len(val) + 64
				}
				return
			}
			for _, m := range x {
				walk(m.Value, depth+1)
			}
		}
	}
	for _, v := range values {
		walk(v, 0)
	}
	return out, nil
}

// entryValue returns the value of a table entry: a record with a name and a text value.
func entryValue(s binrpc.Struct) (string, bool) {
	hasName, hasVal := false, false
	val := ""
	for _, m := range s {
		switch m.Name {
		case "name":
			_, hasName = m.Value.(string)
		case "value":
			val, hasVal = m.Value.(string)
		}
	}
	return val, hasName && hasVal
}
