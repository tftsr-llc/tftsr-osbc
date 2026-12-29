// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// marked is a copy in which the relay was found to hold the session of every call (Mark).
func marked(listing string) string {
	calls, _ := parseCopy([]byte(listing))
	for _, c := range calls {
		listing += fmt.Sprintf("%s%d:%d;\n", heldMark, c.Entry, c.ID)
	}
	return listing
}

func withAnswer(vars string, n int) string {
	return strings.Replace(vars, `3472:7379:a_sdp:v=0\r\no=- 1\r\n`, "3472:7379:a_sdp:"+strings.Repeat("x", n), 1)
}

// A field that is longer than db_text's read buffer keeps the whole table from loading. The answer kept for a repeat is dropped; any other such call is left out.
func TestNoFieldIsLongerThanTheReadBufferOfTheTables(t *testing.T) {
	if ReadBuffer <= maxField {
		t.Fatalf("a field of %d bytes passes the check and not the buffer of %d", maxField, ReadBuffer)
	}
	f := newFixture(t)
	f.save(time.Second)
	f.put("dialog_vars", withAnswer(savedVars("a"), maxField+1), time.Second)
	f.restore(plan, false, 2, FromSave, false)
	if strings.Contains(f.get("dialog_vars"), "3472:7379:a_sdp:") {
		t.Error("the answer that is too long is in the table")
	}
	// what the table of a call is made of, joined, is longer than the buffer
	f = newFixture(t)
	p := plan
	p.CallState = []string{"trunk_id"}
	long := strings.NewReplacer("fkstay", strings.Repeat("f", 40000), "ttkstay", strings.Repeat("t", 40000))
	a, b := twoCopied(100)
	f.put("copy", marked(long.Replace(a)+b), time.Second)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	if r := f.restore(p, false, 1, FromCopy, true); r.LeftOut != 1 {
		t.Errorf("%+v", r)
	}
}

// A missing session says that a BYE came only when the relay held it when the copy was made.
func TestASessionTheRelayNeverHadEndsNoCall(t *testing.T) {
	a, b := twoCopied(100)
	f := newFixture(t)
	f.relayUp = 100 * time.Hour
	f.put("copy", a+b, 2*time.Second) // the relay held neither: started again before
	if r := f.restore(plan, false, 2, FromCopy, false); r.Silent != 2 || r.Ended != 0 {
		t.Fatalf("%+v", r)
	}
	id := f.Started()
	if err := f.Confirm(id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Heard(t.Context(), id, appendTo(a+b)); err != nil {
		t.Fatal(err)
	}
	if len(f.state().Silent) != 2 {
		t.Errorf("the calls that were not heard have lost their mark: %+v", f.state())
	}
	f.now = f.now.Add(time.Hour)
	f.put("copy", a+b, time.Second)
	if r := f.restore(plan, false, 2, FromCopy, false); r.Silent != 2 || r.Ended != 0 {
		t.Errorf("after the kill: %+v", r)
	}
}

func TestMarkNotesWhatTheRelayHolds(t *testing.T) {
	a, b := twoCopied(100)
	f := newFixture(t)
	if _, err := f.Copy(plan, appendTo(a+b)); err != nil {
		t.Fatal(err)
	}
	f.sessions = []string{"kstay@probe"}
	if err := f.Mark(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.sessions = nil // the BYE of the one, after the copy
	if r := f.restore(plan, false, 1, FromCopy, false); r.Ended != 1 || r.Silent != 1 || !strings.Contains(f.get("dialog"), "ktbye@probe") {
		t.Errorf("%+v", r)
	}
	f = newFixture(t)
	if _, err := f.Copy(plan, appendTo(a)); err != nil {
		t.Fatal(err)
	}
	f.relayErr = errors.New("no answer")
	if err := f.Mark(t.Context()); err == nil || strings.Contains(f.get("copy"), heldMark) {
		t.Error("marked without an answer", err)
	}
}

// The same for a save that is read again: a call whose session the relay did not hold at the start before is not ended for not holding it now.
func TestASaveThatIsReadAgainEndsOnlyCallsTheRelayHeld(t *testing.T) {
	f := newFixture(t)
	f.save(time.Second)
	f.sessions = []string{"kother@probe"}
	f.restore(plan, false, 2, FromSave, false)
	f.now = f.now.Add(2 * time.Second)
	if r := f.restore(plan, false, 2, FromSave, false); r.Ended != 0 {
		t.Errorf("%+v", r)
	}
}

// A call without audio at the relay (MSRP alone) is ended by a BYE or a person only.
func TestACallWithoutRelayAudioComesBackAfterAKill(t *testing.T) {
	a, b := twoCopied(100)
	text := strings.ReplaceAll(a, `"media":"1"`, `"media":"0"`)
	f := newFixture(t)
	f.put("copy", text+b, time.Second)
	f.sessions = []string{"kother@probe"}
	if r := f.restore(plan, false, 2, FromCopy, false); r.Ended != 0 || r.Silent != 1 {
		t.Errorf("%+v", r)
	}
	// and with the relay on another host, which says nothing of it
	f = newFixture(t)
	f.put("copy", text+b, time.Second)
	p := plan
	p.Relay = ""
	if r := f.restore(p, false, 1, FromCopy, true); r.LeftOut != 1 {
		t.Errorf("%+v", r)
	}
}

func TestWhatIsTrustedIsAskedOfTheCurrentConfiguration(t *testing.T) {
	vars := func(p Plan, trunk string, extra map[string]string) map[string]string {
		c := &Call{CallID: "x", Vars: map[string]string{"ckey": "k", "trunk_id": trunk, "to_trunk": "sip:192.0.2.9:5060", "trunk_dyn": "0", "tsrc": "media-handover"}}
		for k, v := range extra {
			c.Vars[k] = v
		}
		tb, err := parseTable(p.build([]*Call{c})[fileVars])
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, r := range tb.rows {
			out[r[3]] = strings.TrimSuffix(r[4], "\x00")
		}
		return out
	}
	p := plan
	p.All = []Configured{{Name: "there", Media: "strict-source"}, {Name: "named", Learned: true, Dests: []string{"pbx.example"}}}
	got := vars(p, "there", nil)
	if got["trunk_dyn"] == "1" || got["trunk_ip"] != "" || got["was_ip"] != "192.0.2.9" || got["kept"] != "1" || got["tsrc"] != "strict-source" {
		t.Errorf("a trunk that is there: %v", got)
	}
	// the address that answered, for a trunk with addresses to send to; and again at the next restart
	got = vars(p, "there", map[string]string{"trunk_dyn": "1", "trunk_ip": "192.0.2.77"})
	if got["trunk_dyn"] == "1" || got["was_ip"] != "192.0.2.77" {
		t.Errorf("%v", got)
	}
	if got = vars(p, "there", map[string]string{"was_ip": "192.0.2.77"}); got["was_ip"] != "192.0.2.77" {
		t.Errorf("%v", got)
	}
	if got = vars(p, "gone", nil); got["trunk_dyn"] != "1" || got["trunk_ip"] != "192.0.2.9" || got["was_ip"] != "192.0.2.9" {
		t.Errorf("a trunk that is gone: %v", got)
	}
	got = vars(p, "named", map[string]string{"trunk_dyn": "1", "trunk_ip": "192.0.2.5"})
	if got["trunk_dyn"] != "1" || got["trunk_ip"] != "192.0.2.5" || got["was_ip"] != "" || got["tsrc"] != "" {
		t.Errorf("a trunk whose address is learned: %v", got)
	}
}

func TestTheSlotOfARestoredCallCannotBeABranch(t *testing.T) {
	if !strings.Contains(slotRestored, " ") {
		t.Errorf("%q could be the branch of a Via", slotRestored)
	}
}

func TestExpectedTransfersAreKept(t *testing.T) {
	p := plan
	p.Refer = true
	if !slices.Contains(p.Tables(), ExpectTable) {
		t.Fatal(p.Tables())
	}
	saved := htableHeader + "\n1:p|192.0.2.1|n\\:100:0:0:t\\:psap:0\n"
	f := newFixture(t)
	f.save(time.Second)
	f.put(ExpectTable, saved, time.Second)
	f.restore(p, false, 2, FromSave, false)
	if f.get(ExpectTable) != saved {
		t.Error(f.get(ExpectTable))
	}
	if err := f.Confirm(f.Started()); err != nil || f.get(ExpectTable) != htableHeader+"\n" {
		t.Error("it stays after the start", err)
	}
	for name, content := range map[string]string{"half written": saved[:len(saved)-6], "damaged": "nothing"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.put(ExpectTable, content, time.Second)
			f.restore(p, false, 0, FromNothing, false)
			if f.get(ExpectTable) != htableHeader+"\n" {
				t.Error(f.get(ExpectTable))
			}
		})
	}
	t.Run("old", func(t *testing.T) {
		f := newFixture(t)
		f.put(ExpectTable, saved, MaxAge+time.Second)
		f.restore(p, false, 0, FromNothing, false)
		if f.get(ExpectTable) != htableHeader+"\n" {
			t.Error(f.get(ExpectTable))
		}
	})
}

// A copy that is old goes only when the service answers: while it is down, the start has to be able to say what it lost.
func TestAnOldCopyIsKeptWhileTheServiceIsDown(t *testing.T) {
	f := newFixture(t)
	f.put("copy", copied, MaxAge+time.Minute)
	if _, err := f.Copy(plan, func(string) error { return errors.New("down") }); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(f.Dir + "/copy"); err != nil {
		t.Fatal(err)
	}
	if r := f.restore(plan, false, 0, FromNothing, true); r.LeftOut != 1 {
		t.Errorf("%+v", r)
	}
}
