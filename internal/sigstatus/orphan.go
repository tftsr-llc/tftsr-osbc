// SPDX-License-Identifier: AGPL-3.0-only

package sigstatus

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// An orphan is a dialog of a call that was not answered and that this node has no transaction for: a copy of a ringing call of the other node of a pair,
// left when that node is lost or hands over, or the copies a node gets back after its signalling service restarted. Nothing can answer or cancel it here, no
// timer ever removes it (a ringing 911 call has no time limit), and it holds a place of the license and of its trunk. It is removed by name, never by age
// alone: a call that rings has its transaction, however long it rings.
//
// Only the active node of a pair may remove them: the copies on a standby become the answered calls it takes over.

// OrphanAge is how old an unanswered dialog is before the periodic removal looks at it (a new call has its dialog a moment before its transaction).
const OrphanAge = time.Minute

// RemoveOrphans removes every unanswered dialog that is older than olderThan and has no transaction, and returns their Call-IDs. The dialogs are listed
// before the transactions: what is in the first list and old enough had its transaction long before the second was made. A list that cannot be read
// removes nothing.
func RemoveOrphans(rpc binrpc.RPC, now time.Time, olderThan time.Duration) ([]string, error) {
	values, err := rpc("dlg.briefing", "cFsI")
	if err != nil {
		return nil, fmt.Errorf("sigstatus: the dialogs were not listed: %w", err)
	}
	var old []Dialog
	for _, v := range values {
		s, ok := v.(binrpc.Struct)
		if !ok {
			return nil, errors.New("sigstatus: the listing of the dialogs is not understood")
		}
		state, started := s.Int("state"), s.Int("init_ts")
		if (state == 1 || state == 2) && started > 0 && now.Sub(time.Unix(started, 0)) >= olderThan {
			old = append(old, Dialog{Entry: s.Int("h_entry"), ID: s.Int("h_id"), CallID: s.String("call-id"), FromTag: s.String("from_tag")})
		}
	}
	if len(old) == 0 {
		return nil, nil
	}
	live, err := transactionCallIDs(rpc)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, d := range old {
		if live[d.CallID] {
			continue
		}
		if err := RemoveOrphan(rpc, d); err != nil {
			return removed, err
		}
		removed = append(removed, d.CallID)
	}
	return removed, nil
}

// transactionCallIDs is the Call-IDs of the transactions this node holds.
func transactionCallIDs(rpc binrpc.RPC) (map[string]bool, error) {
	values, err := rpc("tm.list")
	if err != nil {
		return nil, fmt.Errorf("sigstatus: the transactions were not listed: %w", err)
	}
	out := map[string]bool{}
	for _, v := range values {
		s, ok := v.(binrpc.Struct)
		line, found := strings.CutPrefix(strings.TrimSpace(s.String("callid")), "Call-ID:")
		if !found {
			line, found = strings.CutPrefix(strings.TrimSpace(s.String("callid")), "i:")
		}
		if !ok || !found {
			return nil, errors.New("sigstatus: the listing of the transactions is not understood")
		}
		out[strings.TrimSpace(line)] = true
	}
	return out, nil
}

// RemoveOrphan removes one dialog that this node holds without a transaction. The signalling service does it (event_route[htable:expired:orph]): it sends
// itself the message the dialog module has for removing a copy, which ends nothing on the wire and tells the other node nothing, and frees the call's entry.
// A dialog that is not there any more is not an error.
func RemoveOrphan(rpc binrpc.RPC, d Dialog) error {
	args := []any{d.CallID}
	if d.FromTag != "" {
		args = append(args, d.FromTag)
	}
	values, err := rpc("dlg.dlg_list", args...)
	if err != nil {
		return fmt.Errorf("sigstatus: the dialog was not read: %w", err)
	}
	for _, v := range values {
		s, _ := v.(binrpc.Struct)
		if s.Int("h_entry") != d.Entry || s.Int("h_id") != d.ID || (s.Int("state") != 1 && s.Int("state") != 2) {
			continue
		}
		ckey := ""
		for _, m := range s.Struct("variables") {
			one, _ := m.Value.(binrpc.Struct)
			if c := one.String("ckey"); c != "" {
				ckey = c
			}
		}
		key := strconv.FormatInt(d.Entry, 10) + ":" + strconv.FormatInt(d.ID, 10)
		if _, err := rpc("htable.sets", "orph", key, ckey+"|"+d.FromTag+"|"+d.CallID); err != nil {
			return fmt.Errorf("sigstatus: the removal was not asked: %w", err)
		}
	}
	return nil
}
