// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// What is a copy that gets nothing, and what is not one: hold, silence suppression, a call with no audio yet, a session that began to count anew.
func TestASilentCopyIsNotTakenForAQuietCall(t *testing.T) {
	for name, c := range map[string]struct {
		looks []streamCount
		at    int // the look that finds it silent (0: none does)
	}{
		"copied":                         {[]streamCount{{10, 10, 10}, {500, 500, 500}, {1000, 1000, 1000}}, 0},
		"copied, one packet of a second": {[]streamCount{{0, 0, 0}, {500, 500, 1}, {1000, 1000, 2}}, 0},
		"no longer copied":               {[]streamCount{{10, 10, 10}, {500, 500, 500}, {1000, 1000, 500}}, 2},
		"never copied":                   {[]streamCount{{10, 10, 0}, {500, 500, 0}}, 1},
		"never copied, few packets":      {[]streamCount{{0, 0, 0}, {20, 20, 0}, {40, 40, 0}, {60, 60, 0}}, 3},
		"no audio yet":                   {[]streamCount{{0, 0, 0}, {0, 0, 0}, {0, 0, 0}}, 0},
		"silence suppression":            {[]streamCount{{500, 500, 500}, {500, 500, 500}, {503, 503, 500}}, 0},
		"hold: sends, and is not heard":  {[]streamCount{{500, 500, 500}, {1000, 500, 500}, {1500, 500, 500}}, 0},
		"hold: hears music, sends none":  {[]streamCount{{500, 500, 500}, {500, 1000, 500}, {500, 1500, 500}}, 0},
		"counted anew":                   {[]streamCount{{500, 500, 500}, {60, 60, 0}, {70, 70, 5}}, 0},
	} {
		before, got := c.looks[0], 0
		for i, now := range c.looks[1:] {
			silent := false
			if silent, before = now.silent(before); silent && got == 0 {
				got = i + 1
			}
		}
		if got != c.at {
			t.Errorf("%s: found silent at look %d, want %d", name, got, c.at)
		}
	}
}

func leg(in, out int) m {
	return m{"tag": "x", "medias": []any{m{"type": "audio", "streams": []any{m{"stats": m{"packets": in}, "stats_out": m{"packets": out}}, m{"stats": m{"packets": 9999}, "stats_out": m{"packets": 9999}}}}}}
}

// What the relay says of the copies, by both ways of making them.
func TestTheCopiesThatCarryNothingAreFound(t *testing.T) {
	two := func(a, b m) m {
		return m{"medias": append(slices.Clone(a["medias"].([]any)), b["medias"].([]any)...)}
	}
	for _, way := range []string{legPlain, legsOwn} {
		n := newNG(t, map[string]string{})
		s := &Subscriber{Client: &relay.Client{Addr: n.addr}}
		tag := s.newTag(way)
		s.keep(tag, &copyState{callID: "c", from: []string{"ft", "tt"}, stands: true})
		s.keep("not answered yet", &copyState{callID: "c", from: []string{"ft", "tt"}})
		say := func(ft, tt m, one, other m) {
			tags := m{}
			for k, v := range map[string]m{"ft": ft, "tt": tt} {
				if v != nil {
					tags[k] = v
				}
			}
			if way == legPlain && one != nil {
				tags[tag] = two(one, other)
			} else if one != nil {
				tags[tag+"-1"], tags[tag+"-2"] = one, other
			}
			n.set("query", benc(m{"result": "ok", "tags": tags}))
		}
		look := func(what string, broken bool) {
			t.Helper()
			got, err := s.Broken(context.Background())
			if err != nil || len(got) > 1 || (got[tag] != "") != broken {
				t.Errorf("%s, %s: %v %v", way, what, got, err)
			}
		}
		say(leg(100, 100), leg(100, 100), leg(0, 100), leg(0, 100))
		look("the first look", false)
		say(leg(600, 600), leg(600, 600), leg(0, 600), leg(0, 600))
		look("both are copied", false)
		say(leg(1100, 600), leg(600, 1100), leg(0, 1100), leg(0, 600))
		look("the callee is silent", false)
		say(leg(1600, 1100), leg(1100, 1600), leg(0, 1600), leg(0, 600))
		look("the callee speaks and is not copied", true)
		say(leg(1600, 1100), leg(1100, 1600), nil, nil)
		look("the copy is gone", true)
		say(leg(1600, 1100), nil, leg(0, 1600), leg(0, 600))
		look("a side is not copied any more", true)
		say(nil, nil, nil, nil)
		look("the call is gone, a leg of ours is left", false)
		n.set("query", refusal("Unknown call-id"))
		look("the call is gone", false)
		n.set("query", refusal("something else"))
		if got, err := s.Broken(context.Background()); err == nil || len(got) != 0 {
			t.Errorf("%s: a relay that says nothing: %v %v", way, got, err)
		}
	}
}

// The copies of a node with very many recordings are looked at in turn.
func TestAllCopiesHaveTheirTurnOfTheLooks(t *testing.T) {
	n := newNG(t, map[string]string{"query": refusal("Unknown call-id")})
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}}
	for i := 0; i < maxLooked+200; i++ {
		s.keep("t"+strconv.Itoa(i), &copyState{callID: "c" + strconv.Itoa(i), from: []string{"ft", "tt"}, stands: true})
	}
	for want, i := maxLooked, 0; i < 2; want, i = 2*maxLooked, i+1 {
		if _, err := s.Broken(context.Background()); err != nil || len(n.requests()) != want {
			t.Fatalf("%d copies looked at, %v", len(n.requests()), err)
		}
	}
	for tag, st := range s.open {
		if st.looked == 0 {
			t.Fatalf("%s was not looked at", tag)
		}
	}
}

type tagged struct {
	Recording
	tag string
}

func (r tagged) copyTag() string { return r.tag }

// tagDialer gives each recording a tag: the call, and which recording of it.
type tagDialer struct {
	r *watchRig
	n map[string]int
}

func (d tagDialer) Start(ctx context.Context, server string, s Session) (Recording, error) {
	rc, err := d.r.f.Start(ctx, server, s)
	if err != nil {
		return nil, err
	}
	d.r.mu.Lock()
	defer d.r.mu.Unlock()
	d.n[s.CallID]++
	return tagged{rc, s.CallID + "/" + strconv.Itoa(d.n[s.CallID])}, nil
}

func newBrokenRig() (*watchRig, map[string]int) {
	r, n := newWatchRig(), map[string]int{}
	r.svc.Max = 0
	r.svc.Group.Dialer = tagDialer{r, n}
	r.w.MaxTries = 0
	return r, n
}

func (r *watchRig) lose(tags ...string) {
	found := map[string]string{}
	for _, tag := range tags {
		found[tag] = "gone"
	}
	r.w.CheckCopies(context.Background(), func(context.Context) (map[string]string, error) { return found, nil })
	r.w.running.Wait()
}

// The recordings of all calls lose their copies at once: they count as not recorded, each emergency call is named, and the next round records them again, however
// many they are, the emergency calls first. Their sessions at the recording server are ended.
func TestRecordingsThatLostTheirCopyAreMadeAgainAtOnce(t *testing.T) {
	r, n := newBrokenRig()
	var tags []string
	for i := 0; i < 60; i++ {
		id := "c" + strconv.Itoa(i)
		r.pending = append(r.pending, Pending{CallID: id, FromTag: "ft"})
		r.emerg[id] = i >= 50
		tags = append(tags, id+"/1")
	}
	r.w.Tick(context.Background())
	r.lose(tags...)
	if c, e := r.w.NotRecorded(); c != 60 || e != 10 || len(r.f.ended) != 60 {
		t.Fatalf("%d not recorded, %d emergency calls, %d sessions ended", c, e, len(r.f.ended))
	}
	if len(r.alarms) != 10 || !slices.ContainsFunc(r.alarms, func(a string) bool { return strings.Contains(a, "call c59 is no longer recorded: gone") }) || r.svc.Stats().Unrecorded != 10 {
		t.Fatalf("alarms %q, %+v", r.alarms, r.svc.Stats())
	}
	for _, st := range r.svc.Active() {
		if st.Recording || len(st.Servers) != 0 {
			t.Fatalf("listed as %+v", st)
		}
	}
	var order []string
	r.w.Workers, r.w.EmergencyWorkers = 1, 1
	r.svc.Group.Dialer = dialFunc(func(s Session) { r.mu.Lock(); order = append(order, s.CallID); r.mu.Unlock() }, tagDialer{r, n})
	r.w.Tick(context.Background())
	if c, _ := r.w.NotRecorded(); c != 0 || len(order) != 60 {
		t.Fatalf("%d not recorded after the next round, %d dialled", c, len(order))
	}
	// what is found of a recording that was replaced by now is nothing to the new one
	r.lose(tags...)
	if c, _ := r.w.NotRecorded(); c != 0 {
		t.Fatalf("%d not recorded: the new recordings were taken for the old", c)
	}
}

// Every recording of a call loses its copy: the waits grow. An ordinary call is left after a few, and still counted, an emergency call never.
func TestACallWhoseRecordingsAllLoseTheirCopyIsNotRecordedForEver(t *testing.T) {
	for _, emergency := range []bool{false, true} {
		r, n := newBrokenRig()
		r.pending, r.emerg["c"] = []Pending{{CallID: "c", FromTag: "ft"}}, emergency
		start := r.now
		var at []int
		for r.now.Sub(start) < 3*time.Hour {
			before := n["c"]
			r.w.Tick(context.Background())
			if n["c"] != before {
				at = append(at, int(r.now.Sub(start)/time.Second))
				r.lose("c/" + strconv.Itoa(n["c"]))
			}
			r.now = r.now.Add(2 * time.Second)
		}
		want := []int{0, 2, 12, 32, 72, 152, 312} // the first, and six more
		if len(at) < 7 || !slices.Equal(at[:7], want) || !emergency && len(at) != 7 || emergency && len(at) < 35 {
			t.Errorf("emergency %v: recorded %d times, at %v", emergency, len(at), at)
		}
		if c, _ := r.w.NotRecorded(); c != 1 {
			t.Errorf("emergency %v: %d not recorded", emergency, c)
		}
	}
	// one that stood for a long time is a new failure
	r, n := newBrokenRig()
	r.pending = []Pending{{CallID: "c", FromTag: "ft"}}
	r.w.Tick(context.Background())
	for i := 1; i < 20; i++ {
		r.now = r.now.Add(steadyFor)
		r.lose("c/" + strconv.Itoa(i))
		r.w.Tick(context.Background())
		if n["c"] != i+1 {
			t.Fatalf("after %d switchovers: not recorded again at once", i)
		}
	}
}

type byeRec struct {
	tagged
	lost chan struct{}
}

func (r byeRec) Lost() <-chan struct{} { return r.lost }

type byeDialer struct {
	r    *watchRig
	made chan byeRec
}

func (d byeDialer) Start(ctx context.Context, server string, s Session) (Recording, error) {
	rc, err := d.r.f.Start(ctx, server, s)
	b := byeRec{tagged{rc, "tag"}, make(chan struct{})}
	d.made <- b
	return b, err
}

// The server ended the session itself: the copy goes with it, and that is no broken recording. The other way round, a session that ends after its copy was found broken is
// not counted a second time.
func TestAnEndByTheServerIsNotABrokenCopy(t *testing.T) {
	for _, endedFirst := range []bool{true, false} {
		r := newWatchRig()
		made := make(chan byeRec, 9)
		r.svc.Group.Dialer = byeDialer{r, made}
		r.pending, r.emerg["c"] = []Pending{{CallID: "c", FromTag: "ft"}}, true
		r.w.Tick(context.Background())
		rc := <-made
		if endedFirst {
			r.svc.mu.Lock() // the service has not seen it yet
			close(rc.lost)
			r.svc.mu.Unlock()
			if calls, _ := r.svc.breakOff(map[string]string{"tag": "gone"}); len(calls) != 0 {
				t.Error("a recording that the server ended is taken for a broken one")
			}
		} else {
			r.lose("tag")
			close(rc.lost)
		}
		time.Sleep(50 * time.Millisecond)
		r.mu.Lock()
		alarms := slices.Clone(r.alarms)
		r.mu.Unlock()
		if n := r.svc.Stats().Unrecorded; n != 1 || len(alarms) != 1 {
			t.Errorf("ended first %v: counted %d times, alarms %q", endedFirst, n, alarms)
		}
	}
}

// The Call-ID of a recording that is found broken is used by a new call: that one is not taken for the old.
func TestABrokenRecordingOfAnEarlierCallIsNotMadeAgain(t *testing.T) {
	r, n := newBrokenRig()
	r.pending = []Pending{{CallID: "c", FromTag: "ft"}}
	r.w.Tick(context.Background())
	r.w.state["c"] = &watched{fromTag: "new", done: true}
	r.lose("c/1")
	if st := r.w.state["c"]; st.missing || !st.done || n["c"] != 1 {
		t.Fatalf("%+v", st)
	}
}

// A recording that was asked for by hand is made again too, though nothing in the configuration marks the call. When the call ends it is forgotten.
func TestARecordingAskedForByHandIsMadeAgain(t *testing.T) {
	for _, listErr := range []error{nil, errors.New("500 htable: no such table recq")} {
		r, n := newBrokenRig()
		r.perr = listErr
		q := req2("hand", "ft")
		q.Emergency, q.DialogEmergency = true, false // by its To header: asked for by hand, that counts
		if _, err := r.svc.Start(context.Background(), q); err != nil {
			t.Fatal(err)
		}
		r.lose("hand/1")
		if c, e := r.w.NotRecorded(); c != 1 || e != 1 {
			t.Fatalf("%d not recorded, %d emergency calls", c, e)
		}
		r.w.Tick(context.Background())
		if st := r.svc.Active(); n["hand"] != 2 || len(st) != 1 || !st[0].Recording || !st[0].Emergency {
			t.Fatalf("%v: recorded %d times, %+v", listErr, n["hand"], st)
		}
		for i := 2; i <= 9; i++ { // it breaks for ever, and the call ends
			r.lose("hand/" + strconv.Itoa(i))
		}
		r.nocall["hand"] = true
		r.svc.Sweep(context.Background(), func(context.Context, string) error { return ErrNoCall })
		r.now = r.now.Add(time.Hour)
		r.w.Tick(context.Background())
		r.w.Tick(context.Background())
		if c, _ := r.w.NotRecorded(); c != 0 && listErr == nil || len(r.w.asked) != 0 {
			t.Errorf("%v: %d not recorded, %v still asked for after the call", listErr, c, r.w.asked)
		}
	}
	// one that was left is forgotten when its call ends
	r, _ := newBrokenRig()
	if _, err := r.svc.Start(context.Background(), req2("hand", "ft")); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 20; i++ {
		r.lose("hand/" + strconv.Itoa(i))
		r.now = r.now.Add(maxWait)
		r.w.Tick(context.Background())
	}
	if c, _ := r.w.NotRecorded(); c != 1 || len(r.w.asked) != 1 {
		t.Fatalf("%d not recorded, %v", c, r.w.asked)
	}
	r.nocall["hand"] = true
	r.svc.CallEnded("hand")
	r.w.Tick(context.Background())
	r.w.Tick(context.Background())
	if c, _ := r.w.NotRecorded(); c != 0 || len(r.w.asked) != 0 {
		t.Errorf("%d not recorded, %v still asked for after the call", c, r.w.asked)
	}
}

// Of two recordings of a call one loses its copy: the other stands. An administrator's end is obeyed, and a standby looks at nothing.
func TestWhatIsNotRecordedAgain(t *testing.T) {
	r, n := newBrokenRig()
	r.svc.Group.Servers, r.svc.Group.Mode, r.svc.Group.Parallel = []string{"a", "b"}, ModeParallel, 2
	r.pending = []Pending{{CallID: "c", FromTag: "ft"}}
	r.w.Tick(context.Background())
	r.lose("c/1")
	r.w.Tick(context.Background())
	if st := r.svc.Active(); n["c"] != 2 || !st[0].Recording || !slices.Equal(st[0].Servers, []string{"b"}) || !slices.Equal(r.f.ended, []string{"a"}) {
		t.Fatalf("%d recordings made, %+v, ended %v", n["c"], st, r.f.ended)
	}
	r.lose("c/2")
	r.svc.Hold("c")
	r.w.Tick(context.Background())
	if c, _ := r.w.NotRecorded(); n["c"] != 2 || c != 0 {
		t.Fatalf("recorded again against the administrator: %d, %d", n["c"], c)
	}
	r.w.Standby = func() bool { return true }
	r.w.CheckCopies(context.Background(), func(context.Context) (map[string]string, error) { t.Error("a standby looks"); return nil, nil })
}

// A node that has given its role up says nothing to the relay, whatever ends or was left over; it ends its sessions at the recording servers from an address of its
// own, over UDP and TCP. When it is active again its old copies are strangers, which the next recording takes away.
func TestANodeThatLeftEndsItsSessionsAndLeavesTheRelayAlone(t *testing.T) {
	var left atomic.Bool
	media, n := fakeMedia(t)
	b := &PortBudget{Total: 1000}
	media.Ports, media.Left = b, left.Load
	udpServer, tcpServer := newRecorder(t, "200"), newStreamRecorder(t, "200", nil)
	var recs []Recording
	for server, d := range map[string]Dialer{
		udpServer.addr: &UDPDialer{Media: media, Local: "127.0.0.1:0", FromURI: "sip:siprec@127.0.0.1", URI: func(s string) string { return "sip:" + s }},
		tcpServer.addr: streamDialer(media, "tcp", nil),
	} {
		rc, err := d.Start(context.Background(), server, withTags(sample()))
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rc)
	}
	media.owed = map[owedLeg][]string{{"c", "owed"}: nil}
	_ = b.take("owed", 2)
	before := len(n.requests())
	left.Store(true)
	for _, rc := range recs { // the sockets of the sessions are of no use any more
		switch x := rc.(type) {
		case *udpRecording:
			_ = x.pc.Close()
		case *streamRecording:
			x.stopping.Store(true)
			_ = x.sc.conn.Close()
		}
		if err := rc.End(); err != nil {
			t.Errorf("%T: %v", rc, err)
		}
	}
	media.Flush(context.Background())
	if k, err := media.EndCopies(context.Background(), "c", []string{"ft", "tt"}); k != 0 || err != nil {
		t.Error(k, err)
	}
	if _, err := media.Subscribe(context.Background(), "c", []string{"ft", "tt"}); !errors.Is(err, ErrMedia) {
		t.Error(err)
	}
	if err := media.Answer(context.Background(), "c", "tag", plainOffer); !errors.Is(err, ErrMedia) {
		t.Error(err)
	}
	if got := n.requests()[before:]; len(got) != 0 {
		t.Errorf("the relay was sent %q", got)
	}
	if len(media.open) != 0 || len(media.owed) != 0 || b.Held() != 0 {
		t.Errorf("kept: %v, %v, %d ports", media.open, media.owed, b.Held())
	}
	if a, b := udpServer.methods(), tcpServer.methods(); !slices.Contains(a, "BYE") || !slices.Contains(b, "BYE") {
		t.Errorf("the recording servers got %v and %v", a, b)
	}
	old := media.newTag(legPlain)
	if got := media.unknown([]string{old}); !slices.Equal(got, []string{old}) {
		t.Errorf("a copy from before is taken for one that stands: %v", got)
	}
}

// The address of the SBC is at this host, or it is not. What names no address says nothing.
func TestWhetherTheHostHasTheAddress(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:0": true, "192.0.2.77:0": false, "[2001:db8::77]:0": false, "sbc.example:0": true, "": true} {
		if got := HoldsAddress(addr); got != want {
			t.Errorf("%q: %v", addr, got)
		}
	}
}

// A node that gives its role up with very many recordings does not wait for each server's answer in turn.
func TestAStandbyEndsItsRecordingsSideBySide(t *testing.T) {
	r := newWatchRig()
	r.svc.Max = 0
	r.svc.Group.Dialer = lateEnd{r.f}
	for i := 0; i < 200; i++ {
		r.pending = append(r.pending, Pending{CallID: "c" + strconv.Itoa(i), FromTag: "ft"})
	}
	r.w.Tick(context.Background())
	r.w.Standby = func() bool { return true }
	start := time.Now()
	r.w.Round(context.Background())
	if d := time.Since(start); d > 100*time.Millisecond || len(r.svc.Active()) != 0 {
		t.Errorf("the round took %v, %d recordings are left", d, len(r.svc.Active()))
	}
	r.w.running.Wait()
	if d := time.Since(start); d > 3*time.Second || len(r.f.ended) != 200 {
		t.Errorf("%d recordings ended in %v", len(r.f.ended), d)
	}
}

type lateEnd struct{ f *fake }

func (d lateEnd) Start(ctx context.Context, server string, s Session) (Recording, error) {
	rc, err := d.f.Start(ctx, server, s)
	return lateRec{rc}, err
}

type lateRec struct{ Recording }

func (r lateRec) End() error { time.Sleep(50 * time.Millisecond); return r.Recording.End() }
