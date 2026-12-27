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
		if err := removeOrphan(rpc, d); err != nil {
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
		// the header as it was written: a name in any case, or the short form, and the value after the first colon
		name, value, found := strings.Cut(s.String("callid"), ":")
		name = strings.TrimSpace(name)
		if !ok || !found || (!strings.EqualFold(name, "Call-ID") && !strings.EqualFold(name, "i")) {
			return nil, errors.New("sigstatus: the listing of the transactions is not understood")
		}
		out[strings.TrimSpace(value)] = true
	}
	return out, nil
}

// ErrNotOrphan says that a dialog is not (or not yet) taken for an orphan: it was made less than OrphanAge ago, or it has a transaction.
var ErrNotOrphan = errors.New("sigstatus: the dialog is young or has a transaction")

// RemoveOrphan removes one dialog that a person asks for, under the sweep's own rules: it is OrphanAge old and no transaction has its Call-ID. A dialog
// that is not there any more, or has been answered, is not an error.
func RemoveOrphan(rpc binrpc.RPC, d Dialog, now time.Time) error {
	s, err := unanswered(rpc, d)
	if err != nil || s == nil {
		return err
	}
	if started := s.Int("init_ts"); started <= 0 || now.Sub(time.Unix(started, 0)) < OrphanAge {
		return ErrNotOrphan
	}
	live, err := transactionCallIDs(rpc)
	if err != nil {
		return err
	}
	if live[d.CallID] {
		return ErrNotOrphan
	}
	return askRemoval(rpc, d, s)
}

// removeOrphan asks for the removal of a dialog the caller has already found to be an orphan.
func removeOrphan(rpc binrpc.RPC, d Dialog) error {
	s, err := unanswered(rpc, d)
	if err != nil || s == nil {
		return err
	}
	return askRemoval(rpc, d, s)
}

// unanswered reads the dialog; nil when it is not there or not unanswered.
func unanswered(rpc binrpc.RPC, d Dialog) (binrpc.Struct, error) {
	args := []any{d.CallID}
	if d.FromTag != "" {
		args = append(args, d.FromTag)
	}
	values, err := rpc("dlg.dlg_list", args...)
	if err != nil {
		return nil, fmt.Errorf("sigstatus: the dialog was not read: %w", err)
	}
	for _, v := range values {
		s, _ := v.(binrpc.Struct)
		if s.Int("h_entry") == d.Entry && s.Int("h_id") == d.ID && (s.Int("state") == 1 || s.Int("state") == 2) {
			return s, nil
		}
	}
	return nil, nil
}

// askRemoval has the signalling service remove it (event_route[htable:expired:orph]): it sends itself the messages the dialog and table modules have for
// removing a copy, which end nothing on the wire and are not passed on to the other node. A live call of the other node keeps its entries there.
func askRemoval(rpc binrpc.RPC, d Dialog, s binrpc.Struct) error {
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
	return nil
}
