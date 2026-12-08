// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
)

type dialog struct {
	id    int
	call  string
	state int
}

// calls plays the dialogs of the signalling service as Kamailio 6.1.5 answers, behind the service's other commands. The INVITE of
// dialog n had CSeq n; the caller has sent something since, so the CSeq of the caller is 100+n.
type calls struct {
	*service
	dialogs []dialog
	ended   []string
	deafTo  map[string]bool // calls that stay, whatever is sent to them
	refuse  map[string]bool // calls whose command fails
	hidden  int             // dialogs the count has and the listing does not
	answers bool            // a ringing call is answered while it is being cancelled
	tooLong bool
	unfound map[string]bool // calls the listing has and the lookup does not find
}

func (c *calls) run(name string, args ...string) ([]byte, error) {
	if name != "kamcmd" || c.mute {
		return c.service.run(name, args...)
	}
	a := args[2:]
	find := func(call string) int {
		return slices.IndexFunc(c.dialogs, func(d dialog) bool { return d.call == call })
	}
	byID := func(id string) int {
		return slices.IndexFunc(c.dialogs, func(d dialog) bool { return fmt.Sprint(d.id) == id })
	}
	switch a[0] {
	case "stats.get_statistics":
		early, active := 0, c.hidden
		for _, d := range c.dialogs {
			switch d.state {
			case 2:
				early++
			case 3, 4:
				active++
			}
		}
		return fmt.Appendf(nil, "dialog:active_dialogs = %d\ndialog:early_dialogs = %d\n", active, early), nil
	case "dlg.briefing":
		if len(a) != 2 || a[1] != "s:c" {
			return nil, errors.New("the whole listing does not fit what kamcmd reads")
		}
		if c.tooLong {
			return nil, errors.New("exit status 255")
		}
		var b strings.Builder
		for _, d := range c.dialogs {
			fmt.Fprintf(&b, "{\n\th_entry: 7\n\th_id: %d\n\tcall-id: %s\n}\n", d.id, d.call)
		}
		return []byte(b.String()), nil
	case "dlg.dlg_list":
		if len(a) != 2 {
			return nil, nil // a From-tag, which the caller chooses, may not survive the listing: it is not asked with
		}
		var b strings.Builder
		for _, d := range c.dialogs {
			if d.call != strings.TrimPrefix(a[1], "s:") || c.unfound[d.call] {
				continue // an empty reply, not an error
			}
			// the variables carry what came from the network: it must not be taken for the state
			fmt.Fprintf(&b, "{\n\th_entry: 7\n\th_id: %d\n\tstate: %d\n\tcaller: {\n\t\ttag: ft\n\t\tcseq: %d\n\t}\n\tvariables: {\n\t\t{\n\t\t\tsdp: v=0\nstate: 5\ninit_cseq: 999\n\t\t}\n\t\t{\n\t\t\tinit_cseq: %d\n\t\t}\n\t}\n}\n", d.id, d.state, 100+d.id, d.id)
		}
		return []byte(b.String()), nil
	case "dlg.end_dlg":
		i := byID(a[2])
		if i < 0 {
			return []byte("error: 404 - Dialog not found\n"), nil
		}
		if c.refuse[c.dialogs[i].call] {
			return []byte("error: 500 - no\n"), nil
		}
		c.ended = append(c.ended, "BYE "+c.dialogs[i].call)
		if !c.deafTo[c.dialogs[i].call] {
			c.dialogs[i].state = 5
		}
		return nil, nil
	case "tm.cancel":
		i := find(strings.TrimPrefix(a[1], "s:"))
		if i < 0 || a[2] != fmt.Sprintf("s:%d", c.dialogs[i].id) || c.refuse[c.dialogs[i].call] {
			return []byte("error: 400 - Transaction not found\n"), nil
		}
		c.ended = append(c.ended, "CANCEL "+c.dialogs[i].call)
		switch {
		case c.answers:
			c.dialogs[i].state = 4 // the CANCEL cancels nothing, and says it did
		case !c.deafTo[c.dialogs[i].call]:
			c.dialogs[i].state = 5
		}
		return []byte("1\nbranches remaining (waiting for timeout)\n"), nil
	}
	return c.service.run(name, args...)
}

func forceRig(t *testing.T, ds ...dialog) (*rig, *calls) {
	t.Helper()
	r := newRig(t)
	c := &calls{service: r.svc, dialogs: ds, deafTo: map[string]bool{}, refuse: map[string]bool{}}
	r.h.Run = c.run
	r.h.ForceBudget = 100 * time.Millisecond
	if err := r.h.Quiesce(503); err != nil {
		t.Fatal(err)
	}
	return r, c
}

// The calls that remain are ended, each the way its state allows: a BYE to an answered one, a CANCEL to a ringing one.
func TestForceEndsEveryCallThatRemains(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 4}, dialog{2, "b@x", 2}, dialog{3, "-c@x", 3}, dialog{4, "123", 1}, dialog{5, "gone@x", 5})
	var log []string
	r.h.Logf = func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) }
	if err := r.h.Force(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"BYE a@x", "CANCEL b@x", "BYE -c@x", "CANCEL 123"}; !slices.Equal(c.ended, want) {
		t.Errorf("%q", c.ended)
	}
	if text := strings.Join(log, "\n"); !strings.Contains(text, `"a@x"`) || !strings.Contains(text, `"123"`) {
		t.Errorf("the journal does not say which calls were ended: %s", text)
	}
	if r.record(t).Code != 503 || r.svc.running != "503" {
		t.Error("the quiesce did not outlive the force")
	}
}

func TestForceWithNoCallIsDone(t *testing.T) {
	r, c := forceRig(t)
	if err := r.h.Force(); err != nil || len(c.ended) != 0 {
		t.Errorf("%v %v", err, c.ended)
	}
}

// Without a quiesce in force new calls would keep coming while the old ones are cut.
func TestForceIsRefusedUnlessTheServiceIsQuiesced(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 4})
	r.svc.running = "" // it restarted without the state
	if err := r.h.Force(); !errors.Is(err, applyspool.ErrRefused) {
		t.Errorf("%v", err)
	}
	if err := r.h.Resume(); err != nil {
		t.Fatal(err)
	}
	if err := r.h.Force(); !errors.Is(err, applyspool.ErrRefused) {
		t.Errorf("%v", err)
	}
	if len(c.ended) != 0 {
		t.Errorf("%v", c.ended)
	}
}

// root's resume does not wait for a force: the force stops, and cuts no call that came in after it.
func TestForceStopsWhenTheSBCTakesCallsAgain(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 4}, dialog{2, "b@x", 4})
	run := r.h.Run
	r.h.Run = func(name string, args ...string) ([]byte, error) {
		out, err := run(name, args...)
		if len(args) > 2 && args[2] == "dlg.end_dlg" {
			r.svc.running = ""
		}
		return out, err
	}
	if err := r.h.Force(); !errors.Is(err, applyspool.ErrRefused) || len(c.ended) != 1 {
		t.Errorf("%v %v", err, c.ended)
	}
}

// What a command answers is not proof: a CANCEL says it did when the call was answered a moment before.
func TestACallAnsweredWhileItWasBeingCancelledIsEndedWithABye(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 2})
	c.answers = true
	if err := r.h.Force(); err != nil || !slices.Equal(c.ended, []string{"CANCEL a@x", "BYE a@x"}) {
		t.Errorf("%v %v", err, c.ended)
	}
}

func TestForceDoesNotSayDoneWhileACallIsStillThere(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 4}, dialog{2, "b@x", 2}, dialog{3, "c@x", 4}, dialog{4, "d@x", 4})
	c.deafTo["a@x"], c.refuse["b@x"], c.refuse["c@x"] = true, true, true
	err := r.h.Force()
	if err == nil || !strings.Contains(err.Error(), "3 calls") || !strings.Contains(err.Error(), "again") {
		t.Errorf("%v", err)
	}
	byes := 0
	for _, e := range c.ended {
		if e == "BYE a@x" {
			byes++
		}
	}
	if byes != 1 || !slices.Contains(c.ended, "BYE d@x") {
		t.Errorf("one BYE for a call, and the others are not held up: %v", c.ended)
	}
}

func TestForceSaysWhenTheServiceCountsMoreThanItLists(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 4})
	c.hidden = 2
	err := r.h.Force()
	if err == nil || !strings.Contains(err.Error(), "2 ") || len(c.ended) != 1 {
		t.Errorf("%v %v", err, c.ended)
	}
}

func TestForceSaysWhenTheCallsCannotBeListed(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 4})
	c.tooLong = true
	if err := r.h.Force(); err == nil || !strings.Contains(err.Error(), "list") {
		t.Errorf("%v", err)
	}
}

// Two dialogs may carry one Call-ID: each is ended by its own state.
func TestForceTellsDialogsWithOneCallIDApart(t *testing.T) {
	r, c := forceRig(t, dialog{1, "same@x", 5}, dialog{2, "same@x", 4})
	c.dialogs[1].id = 2
	if err := r.h.Force(); err != nil || !slices.Equal(c.ended, []string{"BYE same@x"}) {
		t.Errorf("%v %v", err, c.ended)
	}
}

// A call that is listed and cannot be looked at has not been shown to be over. One that rings without having had an answer from the
// far end is in no count either.
func TestForceDoesNotTakeACallItCannotFindForOneThatEnded(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 1})
	c.unfound = map[string]bool{"a@x": true}
	if err := r.h.Force(); err == nil || !strings.Contains(err.Error(), "1 calls") {
		t.Errorf("%v", err)
	}
}
