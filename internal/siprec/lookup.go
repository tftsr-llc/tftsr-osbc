// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"errors"
	"fmt"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// ErrNoCall is returned for a call the signalling service does not hold as answered.
var ErrNoCall = errors.New("siprec: no answered call has that Call-ID")

// dialogConfirmed is the state of an answered dialog (kamailio's DLG_STATE_CONFIRMED).
const dialogConfirmed = 4

func callIDOK(id string) bool {
	if id == "" || len(id) > 256 {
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
		if !ok || s.String("callid") != callID || s.Int("state") != dialogConfirmed {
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
		if v := one.String("i3i"); v != "" {
			r.Incident = v
		}
	}
	r.Emergency = r.NENACall != "" || r.Incident != ""
	return r, nil
}
