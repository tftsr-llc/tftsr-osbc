// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var watchStart = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// fakeMedia is a relay whose calls change with each question: samples of a call are given one after another, and the last again and again.
type fakeMedia struct {
	calls map[string][]MediaCall
	asked []string
	fail  error
}

func (f *fakeMedia) List(context.Context) ([]string, error) {
	var ids []string
	for id := range f.calls {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, f.fail
}

func (f *fakeMedia) MediaOf(_ context.Context, id string) (MediaCall, error) {
	f.asked = append(f.asked, id)
	s := f.calls[id]
	if len(s) > 1 {
		f.calls[id] = s[1:]
	}
	return s[0], nil
}

func stream(far string, packets int64, sources map[string]int64) MediaStream {
	return MediaStream{Far: far, Signalled: "192.0.2.1:4000", Fixed: true, Packets: packets, Sources: sources}
}

func oneStream(s MediaStream) MediaCall { return MediaCall{Streams: map[string]MediaStream{"a/1": s}} }

func watch(t *testing.T, f *fakeMedia, prev MediaState, at time.Time) MediaState {
	t.Helper()
	st, err := WatchMedia(context.Background(), f, prev, func() time.Time { return at }, func(context.Context, time.Duration) {})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestTwoSourcesAtOnceAreTold(t *testing.T) {
	f := &fakeMedia{calls: map[string][]MediaCall{
		"good": {oneStream(stream("a", 100, map[string]int64{"1": 100}))},
		"bad": {oneStream(stream("a", 100, map[string]int64{"1": 60, "2": 40})),
			oneStream(stream("a", 300, map[string]int64{"1": 160, "2": 140}))},
	}}
	st := watch(t, f, MediaState{}, watchStart)
	if st.Unexpected.Total != 1 || st.Unexpected.Calls[0].ID != "bad" || st.Changed.Total != 0 {
		t.Fatalf("%+v", st)
	}
	if len(f.asked) != 3 { // each once, and the one in doubt again
		t.Errorf("asked %v", f.asked)
	}
	// it goes on: the same call is counted once, and stays among those of now
	f.calls["bad"] = []MediaCall{oneStream(stream("a", 900, map[string]int64{"1": 500, "2": 400})), oneStream(stream("a", 1100, map[string]int64{"1": 600, "2": 500}))}
	st = watch(t, f, st, watchStart.Add(time.Minute))
	if st.Unexpected.Total != 1 || len(st.Unexpected.Calls) != 1 || !st.Unexpected.Calls[0].Last.Equal(watchStart.Add(time.Minute)) {
		t.Fatalf("%+v", st.Unexpected)
	}
	// it is over: the call is forgotten after the hold, the count stays
	st = watch(t, f, st, watchStart.Add(2*time.Minute))
	if len(st.Unexpected.Calls) != 1 {
		t.Errorf("forgotten too soon")
	}
	st = watch(t, f, st, watchStart.Add(12*time.Minute))
	if len(st.Unexpected.Calls) != 0 || st.Unexpected.Total != 1 {
		t.Errorf("%+v", st.Unexpected)
	}
}

// A party that begins a new stream (another device of a hunt group answers, a server of announcements steps back) has two sources one after the other.
func TestASourceThatFollowsAnotherIsNoStranger(t *testing.T) {
	f := &fakeMedia{calls: map[string][]MediaCall{"x": {
		oneStream(stream("a", 100, map[string]int64{"1": 60, "2": 40})), oneStream(stream("a", 200, map[string]int64{"1": 60, "2": 140}))}}}
	if st := watch(t, f, MediaState{}, watchStart); st.Unexpected.Total != 0 {
		t.Errorf("%+v", st)
	}
}

func TestPacketsAStrictSideRefusesAreTold(t *testing.T) {
	strict := func(errs, packets int64) MediaCall {
		s := stream("a", packets, map[string]int64{"1": packets})
		s.Strict, s.Errors = true, errs
		return oneStream(s)
	}
	f := &fakeMedia{calls: map[string][]MediaCall{"x": {strict(0, 100)}}}
	st := watch(t, f, MediaState{}, watchStart)
	f.calls["x"] = []MediaCall{strict(3, 3000)} // now and then an error is no stranger
	st = watch(t, f, st, watchStart.Add(time.Minute))
	if st.Unexpected.Total != 0 {
		t.Fatalf("%+v", st)
	}
	f.calls["x"] = []MediaCall{strict(500, 6000), strict(600, 6100)}
	if st = watch(t, f, st, watchStart.Add(2*time.Minute)); st.Unexpected.Total != 1 {
		t.Errorf("%+v", st)
	}
	// what was counted before the first look says nothing about now
	f.calls["x"] = []MediaCall{strict(9000, 6000), strict(9000, 6100)}
	if st = watch(t, f, MediaState{}, watchStart); st.Unexpected.Total != 0 {
		t.Errorf("the first look: %+v", st)
	}
}

func TestAFarAddressThatChangesWithoutAMessageIsTold(t *testing.T) {
	look := func(first, then MediaStream) MediaState {
		f := &fakeMedia{calls: map[string][]MediaCall{"x": {oneStream(first)}}}
		st := watch(t, f, MediaState{}, watchStart)
		more := then
		more.Packets += 100
		f.calls["x"] = []MediaCall{oneStream(then), oneStream(more)}
		return watch(t, f, st, watchStart.Add(time.Minute))
	}
	a, b := stream("192.0.2.1:4000", 100, nil), stream("198.51.100.9:7000", 200, nil)
	if st := look(a, b); st.Changed.Total != 1 || st.Changed.Calls[0].ID != "x" {
		t.Errorf("moved: %+v", st)
	}
	signalled := b
	signalled.Signalled = "198.51.100.9:7000"
	if st := look(a, signalled); st.Changed.Total != 0 {
		t.Errorf("a re-INVITE moved it: %+v", st)
	}
	early := a
	early.Fixed = false // behind a translation: the first look came before the relay had learned the address
	if st := look(early, b); st.Changed.Total != 0 {
		t.Errorf("learned for the first time: %+v", st)
	}
	if st := look(a, a); st.Changed.Total != 0 {
		t.Errorf("nothing changed: %+v", st)
	}
}

// The other node of a pair holds the sessions too and sees what the active one writes; no packet comes to it, so it says nothing.
func TestACallThatCarriesNothingHereIsNotTold(t *testing.T) {
	a, b := stream("192.0.2.1:4000", 100, nil), stream("198.51.100.9:7000", 200, map[string]int64{"1": 100, "2": 100})
	f := &fakeMedia{calls: map[string][]MediaCall{"x": {oneStream(a)}}}
	st := watch(t, f, MediaState{}, watchStart)
	f.calls["x"] = []MediaCall{oneStream(b)}
	if st = watch(t, f, st, watchStart.Add(time.Minute)); st.Changed.Total+st.Unexpected.Total != 0 {
		t.Errorf("%+v", st)
	}
}

func TestAWatchThatRunsOutOfTimeKeepsWhatItKnew(t *testing.T) {
	f := &fakeMedia{calls: map[string][]MediaCall{"x": {oneStream(stream("a", 1, nil))}, "y": {oneStream(stream("b", 1, nil))}}}
	st := watch(t, f, MediaState{}, watchStart)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := WatchMedia(ctx, f, st, func() time.Time { return watchStart }, func(context.Context, time.Duration) {})
	if err != nil || !got.Incomplete || len(got.Seen) != 2 {
		t.Errorf("%v %+v", err, got)
	}
	f.fail = errors.New("no relay")
	if _, err := WatchMedia(context.Background(), f, st, func() time.Time { return watchStart }, nil); err == nil {
		t.Error("a relay that does not answer gave a result")
	}
}

func TestTheReportNamesAFewCallsEmergencyCallsFirst(t *testing.T) {
	e := MediaEvents{Total: 9}
	for _, id := range []string{"c1", "c2", "c3", "c4\r\nX: \x1b[2J", strings.Repeat("z", 900)} {
		e.Calls = append(e.Calls, MediaEvent{ID: id, First: watchStart, Last: watchStart, Emergency: strings.HasPrefix(id, "c4")})
	}
	r := e.Report()
	if r.Total != 9 || r.Now != 5 || len(r.Names) != 3 || r.Names[0] != "c4X:[2J (emergency)" || !r.Since.Equal(watchStart) {
		t.Errorf("%+v", r)
	}
	e.Calls = e.Calls[4:]
	if r = e.Report(); len(r.Names[0]) > 80 {
		t.Errorf("a name of %d bytes", len(r.Names[0]))
	}
}

func TestTheMediaOfAQueryAnswer(t *testing.T) {
	ep := func(a string, p int64) map[string]any {
		return map[string]any{"address": a, "family": "IPv4", "port": p}
	}
	c := parseMedia(map[string]any{"tags": map[string]any{"ft": map[string]any{"label": EmergencyLabel, "medias": []any{map[string]any{
		"index":         int64(1),
		"ingress SSRCs": []any{map[string]any{"SSRC": int64(161), "packets": int64(40)}, map[string]any{"SSRC": int64(238), "packets": int64(20)}, map[string]any{"SSRC": int64(5), "packets": int64(0)}},
		"streams": []any{
			map[string]any{"endpoint": ep("127.0.0.8", 5), "advertised endpoint": ep("127.0.0.2", 4), "flags": []any{"RTP", "filled", "confirmed", "strict source address"}, "stats": map[string]any{"packets": int64(60), "errors": int64(7)}},
			map[string]any{"endpoint": ep("127.0.0.2", 6), "flags": []any{"RTCP"}, "stats": map[string]any{"packets": int64(1), "errors": int64(0)}}}}}}}})
	s, ok := c.Streams["ft/1"]
	if !ok || !c.Emergency || len(c.Streams) != 1 || s.Far != "127.0.0.8:5" || s.Signalled != "127.0.0.2:4" || !s.Fixed || !s.Strict || s.Packets != 60 || s.Errors != 7 || len(s.Sources) != 2 || s.Sources["238"] != 20 {
		t.Errorf("%+v", c)
	}
	if got := parseMedia(map[string]any{"tags": "x"}); len(got.Streams) != 0 {
		t.Errorf("%+v", got)
	}
}
