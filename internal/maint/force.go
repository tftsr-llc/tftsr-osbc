// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// forceBudget bounds one force. A cancel asked through the management service waits for the request before it, so one run is short:
// it says what is left, and is run again.
const forceBudget = 60 * time.Second

// forceRate is how many calls a second are ended at most. Every call takes memory of the signalling service for the two hang-ups it
// sends, and a burst of thousands exhausts it: the service then drops them, and says it did not.
const forceRate = 200

// resendAfter is how long a call may stay up after its BYE before it gets another.
const resendAfter = 10 * time.Second

// Force ends the calls that are left of a quiesce, emergency calls included (docs/MAINTENANCE.md): a BYE to both sides of an answered
// call, a CANCEL of one that rings. It is refused unless the running service confirms the quiesce, or new calls would keep coming while
// the old ones are cut. What a command answers is not proof that a call has ended, so it goes round until the service has no call
// left, and only then says it is done. A call it cannot end does not stop it from ending the others.
func (h *Helper) Force() error {
	rec, err := ReadRecord(h.record())
	if err != nil {
		return err
	}
	if rec.Code == 0 {
		return refusal{"the SBC is not quiesced: quiesce it first, then force what is left"}
	}
	limit := h.ForceBudget
	if limit == 0 {
		limit = forceBudget
	}
	end := time.Now().Add(limit)
	byed := map[[2]int64]time.Time{} // when each was asked: the dialog stays until its BYE is answered
	for {
		if err := h.stillQuiesced(rec.Code); err != nil {
			return err
		}
		dialogs, err := sigstatus.ListDialogs(h.RPC)
		if err != nil {
			return fmt.Errorf("maint: the calls could not be listed: %w", err)
		}
		left, unreached := 0, 0
		for i, d := range dialogs {
			there, err := h.endCall("force", d, false, func() error { return h.stillQuiesced(rec.Code) }, byed)
			if err != nil {
				return err
			}
			if there {
				left++
			}
			if !time.Now().Before(end) {
				unreached = len(dialogs) - i - 1
				break
			}
		}
		count, err := sigstatus.DialogCount(h.RPC)
		if err != nil {
			return err
		}
		// a call that was not looked at is not known to be over (one that rings without an answer is in no count)
		if left == 0 && unreached == 0 && count == 0 {
			return nil
		}
		if !time.Now().Before(end) {
			return fmt.Errorf("maint: %d calls are still there after %s (and %d listed ones were not looked at in the last round): look at the status, and force again", max(left, count), limit, unreached)
		}
		h.Sleep(pause)
	}
}

// maxCallID is the longest Call-ID the signalling service takes.
const maxCallID = 1024

// EndCall ends the calls with one Call-ID, emergency calls included, because a person asks: a BYE to both sides of an answered call, a CANCEL of one that rings.
// It is the only way to end a call that no side will end (no call is ended by time). It needs no quiesce; the standby of a pair refuses, its calls being copies.
func (h *Helper) EndCall(callID string) error {
	if callID == "" || len(callID) > maxCallID {
		return refusal{"that is no Call-ID"}
	}
	return h.end("end call", "there is no call with that Call-ID", false, false, func(d sigstatus.Dialog) bool { return d.CallID == callID })
}

// EndSource ends every call that is ringing from one address when the command is given, emergency calls included, because a person asks: a source that rings
// the SBC with calls that no side will end holds places for as long as they ring. An answered call is a conversation and is left (no BYE is ever sent), and so
// is a call that arrives after the command.
func (h *Helper) EndSource(address string) error {
	want, err := netip.ParseAddr(address)
	if err != nil {
		return refusal{"that is no IP address"}
	}
	if err := h.notStandby(); err != nil {
		return err
	}
	dialogs, err := sigstatus.ListDialogs(h.RPC)
	if err != nil {
		return fmt.Errorf("maint: the calls could not be listed: %w", err)
	}
	ringing := map[[2]int64]bool{} // the calls of this command, found once
	for _, d := range dialogs {
		state, _, source, err := h.state(d)
		if err != nil {
			return fmt.Errorf("maint: a call could not be read: %w", err)
		}
		if from, perr := netip.ParseAddr(source); (state == 1 || state == 2) && perr == nil && from == want {
			ringing[[2]int64{d.Entry, d.ID}] = true
		}
	}
	none := "there is no ringing call from that address"
	if len(ringing) == 0 {
		return refusal{none}
	}
	return h.end("end source", none, true, true, func(d sigstatus.Dialog) bool { return ringing[[2]int64{d.Entry, d.ID}] })
}

func (h *Helper) notStandby() error {
	if h.Standby() {
		return refusal{"this SBC is the standby of a pair: end the call on the active node"}
	}
	return nil
}

// end ends the dialogs that match, until none is left or the time is up. With ringingOnly, one that has been answered meanwhile is left. found says
// that calls were already seen.
func (h *Helper) end(what, none string, ringingOnly, found bool, match func(sigstatus.Dialog) bool) error {
	guard := h.notStandby
	if err := guard(); err != nil {
		return err
	}
	limit := h.ForceBudget
	if limit == 0 {
		limit = forceBudget
	}
	end := time.Now().Add(limit)
	byed := map[[2]int64]time.Time{}
	for {
		dialogs, err := sigstatus.ListDialogs(h.RPC)
		if err != nil {
			return fmt.Errorf("maint: the calls could not be listed: %w", err)
		}
		left := 0
		for _, d := range dialogs {
			if !match(d) {
				continue
			}
			there, err := h.endCall(what, d, ringingOnly, guard, byed)
			if err != nil {
				return err
			}
			if there {
				left++
				found = true
			} else if len(byed) > 0 {
				found = true
			}
		}
		if left == 0 {
			if !found {
				return refusal{none}
			}
			return nil
		}
		if !time.Now().Before(end) {
			return fmt.Errorf("maint: %d calls are still there after %s: look at the status, and ask again", left, limit)
		}
		h.Sleep(pause)
	}
}

// stillQuiesced asks the running service for the answer it refuses new calls with.
func (h *Helper) stillQuiesced(code int) error {
	running := ""
	values, err := h.RPC("htable.get", "maint", "code")
	var fault *binrpc.Fault
	switch {
	case errors.As(err, &fault) && strings.Contains(fault.Reason, "exist"): // there is no entry: it takes calls
	case err != nil:
		return fmt.Errorf("maint: cannot tell whether the signalling service is quiesced: %w", err)
	case len(values) == 1:
		s, _ := values[0].(binrpc.Struct)
		running = s.Struct("item").String("value")
	}
	if running != strconv.Itoa(code) {
		return refusal{"the signalling service does not refuse new calls as asked: quiesce again first"}
	}
	return nil
}

func (h *Helper) logf(format string, a ...any) {
	if h.Logf != nil {
		h.Logf(format, a...)
	}
}

// state asks for the state of a dialog and the CSeq numbers its INVITE may have had; state 0 is a dialog that was not found. It is
// asked for by the Call-ID and the From-tag: by the Call-ID alone, a peer with many calls under one Call-ID would have every question
// answered with all of them. The one meant is the one with the same numbers. The CSeq
// of the INVITE is in a variable of the dialog (init_cseq); the CSeq of the caller is another one after a PRACK or an UPDATE, and is
// tried when there is no such variable.
func (h *Helper) state(d sigstatus.Dialog) (state int64, cseqs []string, source string, err error) {
	args := []any{d.CallID}
	if d.FromTag != "" { // a caller of the old kind has none
		args = append(args, d.FromTag)
	}
	values, err := h.RPC("dlg.dlg_list", args...)
	if err != nil {
		return 0, nil, "", err
	}
	for _, v := range values {
		s, _ := v.(binrpc.Struct)
		if s.Int("h_entry") != d.Entry || s.Int("h_id") != d.ID {
			continue
		}
		for _, m := range s.Struct("variables") {
			one, _ := m.Value.(binrpc.Struct)
			if a := one.String("caller_ip"); a != "" {
				source = a
			}
			if c := one.String("init_cseq"); c != "" {
				cseqs = append(cseqs, c)
			}
		}
		if c := s.Struct("caller").String("cseq"); c != "" && !slices.Contains(cseqs, c) {
			cseqs = append(cseqs, c)
		}
		return s.Int("state"), cseqs, source, nil
	}
	return 0, nil, "", nil
}

// endCall sends what ends one call, by its state, and says whether the call may still be there: only a dialog that is seen to have
// ended is not (one that is not found is looked for in the next listing). An error is a reason to stop the force; a call that cannot be
// ended is not one.
func (h *Helper) endCall(what string, d sigstatus.Dialog, ringingOnly bool, guard func() error, byed map[[2]int64]time.Time) (there bool, stop error) {
	state, cseqs, _, err := h.state(d)
	if err != nil {
		h.logf("%s: call %q: %v", what, d.CallID, err)
		return true, nil
	}
	switch state {
	case 0:
		return true, nil
	case 5:
		return false, nil
	case 3, 4:
		if ringingOnly { // answered meanwhile: a conversation is never sent a BYE by a command about ringing calls
			return false, nil
		}
	}
	if err := guard(); err != nil {
		return true, err
	}
	switch state {
	case 1, 2: // not answered yet
		noTransaction := len(cseqs) > 0
		for _, cseq := range cseqs {
			_, err := h.RPC("tm.cancel", d.CallID, cseq)
			var fault *binrpc.Fault
			if err != nil && (!errors.As(err, &fault) || !strings.Contains(fault.Reason, "not found")) {
				noTransaction = false
			}
			if err == nil {
				noTransaction = false
				h.logf("%s: call %q: CANCEL asked", what, d.CallID)
				// Noted once, as the script notes a caller's CANCEL (event_route[htable:expired:cxl]): a far end that is silent would keep a 911 call for good. Each
				// note starts its wait again, so it is not repeated.
				if key := [2]int64{-1 - d.Entry, d.ID}; byed[key].IsZero() { // apart from the BYEs: a call answered meanwhile is sent one at once
					if _, err := h.RPC("htable.sets", "cxl", d.CallID, cseq); err == nil {
						byed[key] = time.Now()
					}
				}
				break
			}
		}
		if noTransaction { // a copy of the other node's ringing call: there is nothing to cancel, the dialog itself is removed
			// Asked once (each request starts its wait again), and only of a dialog old enough: a new call has its dialog before its transaction.
			if asked := [2]int64{d.Entry, -1 - d.ID}; byed[asked].IsZero() {
				switch err := sigstatus.RemoveOrphan(h.RPC, d, h.Now()); {
				case err == nil:
					byed[asked] = time.Now()
					h.logf("%s: call %q: no transaction, removal asked", what, d.CallID)
				case !errors.Is(err, sigstatus.ErrNotOrphan):
					h.logf("%s: call %q: %v", what, d.CallID, err)
				}
			}
		}
		h.Sleep(time.Second / forceRate)
	case 3, 4: // answered
		again := h.ResendAfter
		if again == 0 {
			again = resendAfter
		}
		if key := [2]int64{d.Entry, d.ID}; time.Since(byed[key]) >= again {
			_, err := h.RPC("dlg.end_dlg", int(d.Entry), int(d.ID))
			if err == nil {
				byed[key] = time.Now()
			}
			h.logf("%s: call %q: BYE asked: %v", what, d.CallID, errOrOK(err))
			h.Sleep(time.Second / forceRate)
		}
	default:
		h.logf("%s: call %q: a state that is not known: %d", what, d.CallID, state)
	}
	return true, nil
}

func errOrOK(err error) any {
	if err != nil {
		return err
	}
	return "ok"
}
