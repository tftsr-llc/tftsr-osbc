// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The records of the calls a takeover carries over (docs/CDR.md, "High availability"): two real signalling services are the nodes of a pair; the caller and the trunk of a call
// go on with the other node, as they do when the virtual address moves.

// movedPair starts a pair for calls that move. Both nodes have the same trunk: the probe, which is at the first node's address.
func movedPair(t *testing.T, edit func(id int, f Files)) (a, b *sbc) {
	t.Helper()
	trunk := ""
	a, b = startPairEdited(t, func(c *config.Config) {
		if trunk == "" {
			trunk = c.Trunks[0].Host
		}
		c.Trunks[0].Host = trunk
		c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
	}, edit)
	pairIsUp(t, a, b)
	return a, b
}

func pairIsUp(t *testing.T, a, b *sbc) {
	t.Helper()
	wait(t, 60*time.Second, "the nodes see each other", func() bool {
		return strings.Count(a.kamcmd("dmq.list_nodes"), "status: active") >= 2 && strings.Count(b.kamcmd("dmq.list_nodes"), "status: active") >= 2
	})
}

// moveCallsTo tells the probe of s that its calls go on at the address of to.
func (s *sbc) moveCallsTo(to *sbc) {
	s.t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "moved-to"), []byte(to.ip), 0o600); err != nil {
		s.t.Fatal(err)
	}
	s.signal("moved")
}

// killKamailio is a node that is lost: its signalling service is gone at once and says nothing to its peer.
func (s *sbc) killKamailio() {
	s.t.Helper()
	out, err := s.exec("sh", "-c", `for d in /proc/[0-9]*; do if grep -q '^kamailio' "$d/comm" 2>/dev/null; then kill -9 "${d#/proc/}" 2>/dev/null; fi; done; rm -f /run/kamailio/*; true`)
	if err != nil {
		s.t.Fatalf("killing kamailio: %v\n%s", err, out)
	}
}

var queued = regexp.MustCompile(`(?s)name:\s*(\S+)\s*\n\s*value:\s*([^\n]*)`)

// records reads the queue of the node as the CDR service does: every entry must be a record.
func (s *sbc) records() []cdr.Record {
	s.t.Helper()
	var out []cdr.Record
	for _, tbl := range cdr.QueueTables() {
		for _, m := range queued.FindAllStringSubmatch(s.kamcmd("htable.dump", tbl), -1) {
			r, err := cdr.ParseQueueValue(strings.TrimSpace(m[2]))
			if err != nil {
				s.t.Errorf("the queue of %s holds what is no record: %v: %q", s.name, err, m[2])
				continue
			}
			out = append(out, r)
		}
	}
	return out
}

// oneRecord waits for the record of a node, and gives it a moment to make a second one.
func (s *sbc) oneRecord(d time.Duration) cdr.Record {
	s.t.Helper()
	wait(s.t, d, "the node has a record", func() bool { return len(s.records()) > 0 })
	time.Sleep(time.Second)
	rs := s.records()
	if len(rs) != 1 {
		s.t.Fatalf("%d records, want one: %+v", len(rs), rs)
	}
	return rs[0]
}

// complete checks everything a record of an answered 911 call says that was made through node 1 and ended on node.
func complete(t *testing.T, a *sbc, r cdr.Record, node, cause string, after time.Time) {
	t.Helper()
	if r.CallID != "mv1@probe" || r.Node != node || r.EndCause != cause || !r.Answered || r.Status != 200 {
		t.Errorf("the record: %+v", r)
	}
	if !r.Emergency || r.CalledNumberOriginal != "911" || r.CallerNumber != "caller" || r.EgressTrunk != "carrier-a" || r.Dst != a.ip+":5080" || !strings.HasPrefix(r.Src, a.ip+":") {
		t.Errorf("what the record says of the call: %+v", r)
	}
	if r.StartTime.Before(after.Add(-2*time.Second)) || r.StartTime.After(time.Now()) || r.AnswerTime == nil || r.AnswerTime.Before(r.StartTime) || r.EndTime.Before(*r.AnswerTime) ||
		r.DurationSeconds != int(r.EndTime.Sub(*r.AnswerTime)/time.Second) {
		t.Errorf("the times of the record: %+v", r)
	}
	if len(r.Unknown) != 0 {
		t.Errorf("the record says %v is not known, and all of it was", r.Unknown)
	}
}

// heldBy waits until n holds one confirmed call.
func heldBy(t *testing.T, n *sbc) {
	t.Helper()
	wait(t, 15*time.Second, "the node holds the confirmed call", func() bool {
		st := n.dialogStates()
		return len(st) == 1 && st[0] == "4"
	})
}

// An answered call that ends on the node that took it over has its whole record there, whichever side hangs up.
func TestACallThatEndsOnTheOtherNodeHasItsRecord(t *testing.T) {
	for by, cause := range map[string]string{"caller": cdr.CauseCallerHangup, "trunk": cdr.CauseCalleeHangup} {
		t.Run(by, func(t *testing.T) {
			a, b := movedPair(t, nil)
			started := time.Now()
			result := a.probeAsync("moved-" + by)
			a.waitFor("established", 20*time.Second)
			heldBy(t, b)
			time.Sleep(2 * time.Second) // a duration that is not 0
			a.killKamailio()
			a.moveCallsTo(b)
			if got := result(); got != "OK" {
				t.Fatalf("the call did not end on the other node: %s", got)
			}
			r := b.oneRecord(10 * time.Second)
			complete(t, a, r, "node2", cause, started)
			if r.DurationSeconds < 2 {
				t.Errorf("the call lasted %d s", r.DurationSeconds)
			}
			if n := b.stat("cdr_unmade") + b.stat("cdr_dropped"); n != 0 {
				t.Errorf("%d records are counted as lost", n)
			}
		})
	}
}

// A call that an administrator ends after the takeover.
func TestACallAnAdministratorEndsOnTheOtherNodeHasItsRecord(t *testing.T) {
	a, b := movedPair(t, nil)
	started := time.Now()
	result := a.probeAsync("moved-sbc")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	a.killKamailio()
	a.moveCallsTo(b)
	a.waitFor("moved-1", 10*time.Second)
	b.endAllDialogs()
	if got := result(); got != "trunk=BYE caller=BYE" {
		t.Errorf("the ends of the call: %s", got)
	}
	complete(t, a, b.oneRecord(10*time.Second), "node2", cdr.CauseForced, started)
}

// endAllDialogs ends every dialog of the node the way the management service does.
func (s *sbc) endAllDialogs() {
	s.t.Helper()
	l := s.kamcmd("dlg.list")
	entry, id := regexp.MustCompile(`h_entry:\s*(\d+)`).FindStringSubmatch(l), regexp.MustCompile(`h_id:\s*(\d+)`).FindStringSubmatch(l)
	if entry == nil || id == nil {
		s.t.Fatalf("no dialog to end:\n%s", l)
	}
	s.kamcmd("dlg.end_dlg", entry[1], id[1])
}

// The last timer, which both nodes have, when no node acted at the cap (that the active node alone acts there: callstate_integration_test.go): whichever node ends the call, and if both do, there is one
// record of it in the end.
func TestACallThatReachesItsTimeLimitOnBothNodesIsOneRecord(t *testing.T) {
	short := func(_ int, f Files) {
		k := regexp.MustCompile(`modparam\("dialog", "default_timeout", \d+\)`).ReplaceAllString(f["kamailio.cfg"], `modparam("dialog", "default_timeout", 9)`)
		// ... and what tells the end of a long call from that of one without an ACK is made as short
		f["kamailio.cfg"] = regexp.MustCompile(`\$var\(cdr_dur\) >= \d+ && `).ReplaceAllString(k, "$$var(cdr_dur) >= 5 && ")
	}
	a, b := movedPair(t, short)
	started := time.Now()
	result := a.probeAsync("moved-sbc")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	a.moveCallsTo(b)
	result() // the script lets go of the call at the limit and tells the ends nothing, on every node: this is about the record
	all := func() []cdr.Record { return append(a.records(), b.records()...) }
	wait(t, 30*time.Second, "a node has the record", func() bool { return len(all()) > 0 })
	time.Sleep(3 * time.Second) // the timers of the two nodes are not of one second
	rs := all()
	if len(rs) > 2 || len(a.records()) > 1 || len(b.records()) > 1 {
		t.Fatalf("%d records: %+v", len(rs), rs)
	}
	for _, r := range rs {
		if r.ID != rs[0].ID {
			t.Errorf("two records of one call have two identifiers: %+v", rs)
		}
		complete(t, a, r, r.Node, cdr.CauseMaxDuration, started)
	}
	if n := a.stat("cdr_unmade") + b.stat("cdr_unmade"); n != 0 {
		t.Errorf("%d records are counted as lost", n)
	}
}

// There and back: the first node is lost and comes back, takes the call from the second, and the call ends there. One record, and it is whole.
func TestACallThatIsTakenOverTwiceHasOneRecord(t *testing.T) {
	a, b := movedPair(t, nil)
	started := time.Now()
	result := a.probeAsyncFor(4*time.Minute, "moved-back-caller")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	a.killKamailio()
	a.moveCallsTo(b)
	a.waitFor("moved-1", 10*time.Second)
	a.launchKamailio()
	wait(t, 60*time.Second, "the node that came back answers", func() bool {
		_, err := a.exec("kamcmd", "core.uptime")
		return err == nil
	})
	pairIsUp(t, a, b)
	heldBy(t, a)
	wait(t, 30*time.Second, "the node that came back has what the call keeps for its record", func() bool {
		return strings.Contains(a.kamcmd("htable.dump", "cdrl"), "name:")
	})
	if rs := append(a.records(), b.records()...); len(rs) != 0 {
		t.Fatalf("records of a call that is up: %+v", rs)
	}
	a.moveCallsTo(a)
	if got := result(); got != "OK" {
		t.Fatalf("the call did not end on the first node: %s", got)
	}
	complete(t, a, a.oneRecord(10*time.Second), "node1", cdr.CauseCallerHangup, started)
	time.Sleep(2 * time.Second)
	if rs := b.records(); len(rs) != 0 {
		t.Errorf("the second node wrote one too: %+v", rs)
	}
	if left := b.kamcmd("htable.dump", "cdrl"); strings.Contains(left, "name:") {
		t.Errorf("what the call kept is left on the second node: %s", left)
	}
}

// The last moment: the answer reached the other node's dialog, and what the call keeps for its record did not (the node was lost in between), or it comes from a node of the release
// before, which does not send it. The record is made from the dialog: what was settled after the INVITE was sent is said to be unknown.
func TestACallWhoseRecordDataDidNotArriveIsARecordThatSaysSo(t *testing.T) {
	a, b := movedPair(t, func(id int, f Files) {
		if id == 1 {
			f["kamailio.cfg"] = regexp.MustCompile(`(cdrl=>size=14;autoexpire=\d+;)dmqreplicate=1;`).ReplaceAllString(f["kamailio.cfg"], "$1")
		}
	})
	started := time.Now()
	result := a.probeAsync("moved-caller")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	a.killKamailio()
	a.moveCallsTo(b)
	if got := result(); got != "OK" {
		t.Fatalf("the call did not end on the other node: %s", got)
	}
	r := b.oneRecord(10 * time.Second)
	if len(r.Unknown) != 1 || r.Unknown[0] != cdr.UnknownRing {
		t.Errorf("unknown: %v, want the ring time alone", r.Unknown)
	}
	r.Unknown = nil
	complete(t, a, r, "node2", cdr.CauseCallerHangup, started)
}

// A call that rings when its node is lost: the other node cannot answer it, and it is recorded as a call whose end is not known.
func TestACallThatRangWhenItsNodeWasLostHasARecord(t *testing.T) {
	a, b := movedPair(t, func(_ int, f Files) {
		f["kamailio.cfg"] = regexp.MustCompile(`(\$shtex\(cdrl=>\$var\(cdr_pk\)\)) = \d+;`).ReplaceAllString(f["kamailio.cfg"], "$1 = 8;")
	})
	result := a.probeAsync("moved-ringing")
	a.waitFor("established", 20*time.Second)
	wait(t, 5*time.Second, "the other node has what is known of the call", func() bool { return strings.Contains(b.kamcmd("htable.dump", "cdrl"), "name:") })
	a.killKamailio()
	a.moveCallsTo(b)
	if got := result(); got != "not-answered" {
		t.Fatalf("the ringing call: %s", got)
	}
	r := b.oneRecord(40 * time.Second)
	if r.CallID != "mvr1@probe" || r.Answered || r.EndCause != cdr.CauseError || !r.Emergency || r.EgressTrunk != "carrier-a" || r.Node != "node2" {
		t.Errorf("the record: %+v", r)
	}
	for _, u := range []string{cdr.UnknownRing, cdr.UnknownStatus, cdr.UnknownEnd} {
		if !strings.Contains(strings.Join(r.Unknown, " "), u) {
			t.Errorf("the record does not say that %s is unknown: %v", u, r.Unknown)
		}
	}
}

// A call that ends where it was made leaves nothing behind on either node, answered or not.
func TestACallThatEndsWhereItWasMadeLeavesNothingOnTheOtherNode(t *testing.T) {
	a, b := movedPair(t, nil)
	for _, scenario := range []string{"trunk-bye", "reject-initial"} {
		a.probe(scenario)
	}
	wait(t, 10*time.Second, "both tables are empty", func() bool {
		return !strings.Contains(a.kamcmd("htable.dump", "cdrl")+b.kamcmd("htable.dump", "cdrl"), "name:")
	})
	if rs := a.records(); len(rs) != 2 {
		t.Errorf("%d records on the node of the calls, want 2: %+v", len(rs), rs)
	}
	if rs := b.records(); len(rs) != 0 {
		t.Errorf("the other node wrote records: %+v", rs)
	}
}

// The data of a call that rings is kept for as long as a call may ring; the answer makes that as long as a call may last, on both nodes.
func TestTheRecordDataOfAnAnsweredCallOutlivesTheRinging(t *testing.T) {
	a, b := movedPair(t, func(_ int, f Files) {
		was := f["kamailio.cfg"]
		f["kamailio.cfg"] = regexp.MustCompile(`(\$shtex\(cdrl=>\$var\(cdr_pk\)\)) = \d+;`).ReplaceAllString(was, "$1 = 6;")
		if f["kamailio.cfg"] == was {
			t.Error("the life of the entry of a call that rings was not found")
		}
	})
	started := time.Now()
	result := a.probeAsync("moved-caller")
	a.waitFor("established", 20*time.Second)
	heldBy(t, b)
	time.Sleep(12 * time.Second)
	for _, n := range []*sbc{a, b} {
		if c := strings.Count(n.kamcmd("htable.dump", "cdrl"), "name:"); c != 1 {
			t.Errorf("%s keeps the data of %d calls, want 1", n.name, c)
		}
	}
	a.killKamailio()
	a.moveCallsTo(b)
	if got := result(); got != "OK" {
		t.Fatal(got)
	}
	complete(t, a, b.oneRecord(10*time.Second), "node2", cdr.CauseCallerHangup, started)
}

// Whoever has seen the INVITE of an emergency call can send one with the same Call-ID, tag, CSeq and branch. That it is refused is a record of its own, one for the two times it came, and the call keeps its record.
func TestTheRefusalOfACopiedINVITEDoesNotTakeTheRecordOfTheCall(t *testing.T) {
	s := startSBCConfig(t, func(c *config.Config) {
		c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
	}, nil)
	got := s.probe("replay-from-stranger")
	if !strings.HasSuffix(got, "bye=OK") || strings.Count(got, "SIP/2.0 4") != 2 {
		t.Errorf("the probe: %s", got)
	}
	var call, refused int
	wait(t, 10*time.Second, "two records", func() bool { return len(s.records()) >= 2 })
	for _, r := range s.records() {
		switch {
		case r.CalledNumberOriginal == "911" && r.Emergency && r.Answered && r.EndCause == cdr.CauseCallerHangup:
			call++
		case r.CalledNumberOriginal == "777" && !r.Emergency && !r.Answered:
			refused++
		default:
			t.Errorf("a record of what did not happen: %+v", r)
		}
	}
	if call != 1 || refused != 1 {
		t.Errorf("%d records of the call and %d of the refusal, want one of each", call, refused)
	}
}
