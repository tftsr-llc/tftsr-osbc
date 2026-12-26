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
	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

type dialog struct {
	id    int
	call  string
	state int
}

// calls plays the control socket of the signalling service as Kamailio 6.1.5 answers on it, beside the service's other commands. The
// INVITE of dialog n had CSeq n; the caller has sent something since, so the CSeq of the caller is 100+n.
type calls struct {
	*service
	dialogs []dialog
	ended   []string
	noted   []string        // the calls noted as cancelled (table cxl)
	deafTo  map[string]bool // calls that stay, whatever is sent to them
	refuse  map[string]bool // calls whose command fails
	hidden  int             // dialogs the count has and the listing does not
	answers bool            // a ringing call is answered while it is being cancelled
	broken  bool            // the listing cannot be read
	unfound map[string]bool // calls the listing has and the lookup does not find
	from    map[int]string  // the address each dialog came from
	young   map[int]bool    // dialogs made just now (the others are old)
	now     func() time.Time
	orphan  map[string]bool // unanswered dialogs with no transaction (copies of the other node's calls)
	lost    map[string]int  // BYEs of a call that the service says it sent and did not (it was short of memory)
}

func (c *calls) rpc(method string, args ...any) ([]any, error) {
	if c.mute {
		return nil, errors.New("no answer")
	}
	find := func(ok func(dialog) bool) int { return slices.IndexFunc(c.dialogs, ok) }
	switch method {
	case "tm.list":
		var out []any
		for _, d := range c.dialogs {
			if !c.orphan[d.call] {
				out = append(out, binrpc.Struct{{Name: "callid", Value: "Call-ID: " + d.call + "\r\n"}})
			}
		}
		return out, nil
	case "htable.sets":
		c.noted = append(c.noted, fmt.Sprint(args...))
		if args[0] == "orph" {
			i := find(func(d dialog) bool { return args[1] == fmt.Sprintf("7:%d", d.id) })
			if i >= 0 {
				c.dialogs[i].state = 5
			}
		}
		return nil, nil
	case "htable.get":
		if c.running == "" {
			return nil, &binrpc.Fault{Code: 500, Reason: "Key name doesn't exist in htable."}
		}
		return []any{binrpc.Struct{{Name: "item", Value: binrpc.Struct{{Name: "name", Value: "code"}, {Name: "value", Value: c.running}}}}}, nil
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
		return []any{fmt.Sprintf("dialog:active_dialogs = %d", active), fmt.Sprintf("dialog:early_dialogs = %d", early)}, nil
	case "dlg.briefing":
		if c.broken {
			return nil, errors.New("the reply is not whole")
		}
		var out []any
		for _, d := range c.dialogs {
			out = append(out, binrpc.Struct{{Name: "h_entry", Value: int64(7)}, {Name: "h_id", Value: int64(d.id)}, {Name: "call-id", Value: d.call}, {Name: "from_tag", Value: fmt.Sprintf("tag%d", d.id)}})
		}
		return out, nil
	case "dlg.dlg_list":
		var out []any // every dialog with the Call-ID, or the one with the From-tag too; none is an empty reply, not a refusal
		for _, d := range c.dialogs {
			if d.call != args[0] || (len(args) == 2 && args[1] != fmt.Sprintf("tag%d", d.id)) || c.unfound[d.call] {
				continue
			}
			variable := func(k, v string) binrpc.Member { return binrpc.Member{Value: binrpc.Struct{{Name: k, Value: v}}} }
			out = append(out, binrpc.Struct{
				{Name: "h_entry", Value: int64(7)}, {Name: "h_id", Value: int64(d.id)}, {Name: "state", Value: int64(d.state)},
				{Name: "init_ts", Value: c.started(d.id)},
				{Name: "caller", Value: binrpc.Struct{{Name: "cseq", Value: fmt.Sprint(100 + d.id)}}},
				{Name: "variables", Value: binrpc.Struct{variable("sdp", "v=0\r\nstate: 5\r\ninit_cseq: 999\r\n"), variable("init_cseq", fmt.Sprint(d.id)), variable("caller_ip", c.from[d.id])}},
			})
		}
		return out, nil
	case "dlg.end_dlg":
		i := find(func(d dialog) bool { return d.id == args[1].(int) })
		if i < 0 {
			return nil, &binrpc.Fault{Code: 404, Reason: "Dialog not found"}
		}
		if c.refuse[c.dialogs[i].call] {
			return nil, &binrpc.Fault{Code: 500, Reason: "no"}
		}
		c.ended = append(c.ended, "BYE "+c.dialogs[i].call)
		if c.lost[c.dialogs[i].call] > 0 {
			c.lost[c.dialogs[i].call]--
			return nil, nil
		}
		if !c.deafTo[c.dialogs[i].call] {
			c.dialogs[i].state = 5
		}
		return nil, nil
	case "tm.cancel":
		i := find(func(d dialog) bool { return d.call == args[0] })
		if i >= 0 && c.refuse[c.dialogs[i].call] {
			return nil, &binrpc.Fault{Code: 500, Reason: "no"}
		}
		if i < 0 || args[1] != fmt.Sprint(c.dialogs[i].id) || c.orphan[c.dialogs[i].call] {
			return nil, &binrpc.Fault{Code: 400, Reason: "Transaction not found"}
		}
		c.ended = append(c.ended, "CANCEL "+c.dialogs[i].call)
		switch {
		case c.answers:
			c.dialogs[i].state = 4 // the CANCEL cancels nothing, and says it did
		case !c.deafTo[c.dialogs[i].call]:
			c.dialogs[i].state = 5
		}
		return []any{int64(1), "branches remaining (waiting for timeout)"}, nil
	}
	return nil, &binrpc.Fault{Code: 500, Reason: "no such command"}
}

// started is when a dialog was made: an hour ago, or now for a young one.
func (c *calls) started(id int) int64 {
	if c.young[id] {
		return c.now().Unix()
	}
	return c.now().Add(-time.Hour).Unix()
}

func forceRig(t *testing.T, ds ...dialog) (*rig, *calls) {
	t.Helper()
	r := newRig(t)
	c := &calls{service: r.svc, dialogs: ds, deafTo: map[string]bool{}, refuse: map[string]bool{}}
	r.h.RPC = c.rpc
	c.now = func() time.Time { return r.h.Now() }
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
	r.h.RPC = func(method string, args ...any) ([]any, error) {
		out, err := c.rpc(method, args...)
		if method == "dlg.end_dlg" {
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
	c.broken = true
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

func TestForceEndsThousandsOfCalls(t *testing.T) {
	ds := make([]dialog, 6000)
	for i := range ds {
		ds[i] = dialog{i + 1, fmt.Sprintf("c%d@x", i), 4}
	}
	r, c := forceRig(t, ds...)
	r.h.ForceBudget = time.Minute
	if err := r.h.Force(); err != nil || len(c.ended) != len(ds) {
		t.Errorf("%v: %d of %d", err, len(c.ended), len(ds))
	}
}

// Kamailio answers ok to a BYE it could not send: a call that is still up a while later gets another.
func TestAByeThatDidNotLeaveIsSentAgain(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 4})
	c.lost = map[string]int{"a@x": 1}
	r.h.ResendAfter, r.h.ForceBudget = 20*time.Millisecond, 2*time.Second
	if err := r.h.Force(); err != nil || len(c.ended) != 2 {
		t.Errorf("%v %v", err, c.ended)
	}
}

// Thousands of hang-ups at once exhaust the memory of the signalling service: they go out at a bounded rate.
func TestTheCallsAreEndedAtABoundedRate(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a@x", 4}, dialog{2, "b@x", 2}, dialog{3, "c@x", 4}, dialog{4, "d@x", 5})
	var paced time.Duration
	r.h.Sleep = func(d time.Duration) {
		if d < pause {
			paced += d
		}
	}
	if err := r.h.Force(); err != nil || len(c.ended) != 3 || paced != 3*time.Second/forceRate {
		t.Errorf("%v %v %s", err, c.ended, paced)
	}
}

// A peer can open many calls with one Call-ID: each is asked for by its From-tag too, or every question is answered with all of them.
func TestEachCallIsAskedForByItsFromTagToo(t *testing.T) {
	r, c := forceRig(t, dialog{1, "same@x", 4}, dialog{2, "same@x", 4}, dialog{3, "same@x", 4})
	most := 0
	r.h.RPC = func(method string, args ...any) ([]any, error) {
		out, err := c.rpc(method, args...)
		if method == "dlg.dlg_list" {
			most = max(most, len(out))
		}
		return out, err
	}
	if err := r.h.Force(); err != nil || len(c.ended) != 3 || most != 1 {
		t.Errorf("%v %v: %d dialogs in one answer", err, c.ended, most)
	}
}

// Force is the last resort: a Call-ID the reaper would not trust does not keep any call up.
func TestAnOddCallIDDoesNotStopForce(t *testing.T) {
	r, c := forceRig(t, dialog{1, "a b", 4}, dialog{2, strings.Repeat("x", 2000), 4}, dialog{3, "c@x", 4})
	if err := r.h.Force(); err != nil || len(c.ended) != 3 {
		t.Errorf("%v: %d ended", err, len(c.ended))
	}
}
