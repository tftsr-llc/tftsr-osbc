// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// forceBudget bounds one force. A cancel asked through the management service waits for the request before it, so one run is short:
// it says what is left, and is run again.
const forceBudget = 45 * time.Second

// maxCSeqs bounds the CSeq numbers one CANCEL is tried with.
const maxCSeqs = 32

// listed is a dialog of the brief listing of the signalling service.
type listed struct{ entry, id, call string }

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
	byed := map[string]bool{} // a BYE is sent once: the dialog stays until it is answered
	for {
		if err := h.stillQuiesced(rec.Code); err != nil {
			return err
		}
		// the Call-ID and the dialog's own numbers only: kamcmd reads 128 KB of a reply and no more, and the Call-ID is the one
		// value of a caller that the configuration keeps to printable characters without blanks, so no line can be made up
		out, err := h.kamcmd("dlg.briefing", "s:c")
		if err != nil {
			return fmt.Errorf("maint: the calls could not be listed (more than kamcmd can read?): %w", err)
		}
		left := 0
		for _, d := range parseBriefing(out) {
			there, err := h.endCall(d, rec.Code, byed)
			if err != nil {
				return err
			}
			if there {
				left++
			}
			if !time.Now().Before(end) {
				break
			}
		}
		count, err := sigstatus.DialogCount(h.Run)
		if err != nil {
			return err
		}
		if left == 0 && count == 0 {
			return nil
		}
		if !time.Now().Before(end) {
			return fmt.Errorf("maint: %d calls are still there after %s: look at the status, and force again", max(left, count), limit)
		}
		h.Sleep(pause)
	}
}

func (h *Helper) stillQuiesced(code int) error {
	running, err := sigstatus.RunningMaintenance(h.Run)
	if err != nil {
		return fmt.Errorf("maint: cannot tell whether the signalling service is quiesced: %w", err)
	}
	if running != code {
		return refusal{"the signalling service does not refuse new calls as asked: quiesce again first"}
	}
	return nil
}

func (h *Helper) logf(format string, a ...any) {
	if h.Logf != nil {
		h.Logf(format, a...)
	}
}

// kamcmd runs a command of the signalling service. It exits 0 when the service refused the command, and says so in what it prints.
func (h *Helper) kamcmd(args ...string) (string, error) {
	b, err := h.Run("kamcmd", append([]string{"-s", sigstatus.ControlSocket}, args...)...)
	out := string(b)
	if err == nil && strings.HasPrefix(strings.TrimSpace(out), "error: ") {
		line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
		err = errors.New("maint: " + line)
	}
	return out, err
}

func parseBriefing(out string) []listed {
	var all []listed
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		if k == "h_entry" {
			all = append(all, listed{entry: v})
			continue
		}
		if len(all) == 0 {
			continue
		}
		d := &all[len(all)-1]
		switch {
		case k == "h_id" && d.id == "":
			d.id = v
		case k == "call-id" && d.call == "":
			d.call = v
		}
	}
	return all
}

// state asks for the state of a dialog and the CSeq numbers its INVITE may have had; an empty state is a dialog that was not found.
// It is asked for by the Call-ID alone (a From-tag is the caller's to choose, and may not survive a listing), which gives every dialog
// with that Call-ID: the one meant is the one with the same numbers. Its state and the CSeq of the caller come before anything the
// network filled in. The CSeq of the INVITE is in the variables of the dialog (init_cseq), beside values that could imitate it, and the
// CSeq of the caller is another one after a PRACK or an UPDATE: every candidate is tried, which can only reach an INVITE of this same
// Call-ID, and every call is being ended.
func (h *Helper) state(d listed) (state string, cseqs []string, err error) {
	out, err := h.kamcmd("dlg.dlg_list", "s:"+d.call) // s: keeps an id that looks like a number or an option a string
	if err != nil {
		return "", nil, err
	}
	entry, ours, found, caller, own := "", false, false, false, ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "caller: {" {
			caller = true
		}
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		switch k {
		case "h_entry":
			entry = v
			continue
		case "h_id": // the head of a dialog
			if ours = !found && entry == d.entry && v == d.id; ours {
				found, caller = true, false
			}
			continue
		}
		if !ours {
			continue
		}
		switch {
		case k == "state" && state == "":
			state = v
		case k == "cseq" && caller && own == "":
			own = v
		case k == "init_cseq" && isNumber(v) && len(cseqs) < maxCSeqs && !slices.Contains(cseqs, v):
			cseqs = append(cseqs, v)
		}
	}
	if isNumber(own) && !slices.Contains(cseqs, own) {
		cseqs = append(cseqs, own)
	}
	return state, cseqs, nil
}

func isNumber(s string) bool {
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

// endCall sends what ends one call, by its state, and says whether the call may still be there: only a dialog that is seen to have
// ended is not (one that is not found is looked for in the next listing). An error is a reason to stop the force;
// a call that cannot be ended is not one.
func (h *Helper) endCall(d listed, code int, byed map[string]bool) (there bool, stop error) {
	state, cseqs, err := h.state(d)
	if err != nil {
		h.logf("force: call %q: %v", d.call, err)
		return true, nil
	}
	switch state {
	case "":
		return true, nil
	case "5":
		return false, nil
	}
	if err := h.stillQuiesced(code); err != nil {
		return true, err
	}
	switch state {
	case "1", "2": // not answered yet
		for _, cseq := range cseqs {
			if _, err := h.kamcmd("tm.cancel", "s:"+d.call, "s:"+cseq); err == nil {
				h.logf("force: call %q: CANCEL asked", d.call)
			}
		}
	case "3", "4": // answered
		if key := d.entry + ":" + d.id; !byed[key] {
			_, err := h.kamcmd("dlg.end_dlg", d.entry, d.id)
			byed[key] = err == nil
			h.logf("force: call %q: BYE asked: %v", d.call, errOrOK(err))
		}
	default:
		h.logf("force: call %q: a state that is not known: %q", d.call, state)
	}
	return true, nil
}

func errOrOK(err error) any {
	if err != nil {
		return err
	}
	return "ok"
}
