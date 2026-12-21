// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestThePairStatusOfAStandbyThatHearsAnActivePeer(t *testing.T) {
	r := newRig(t, 2)
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 3, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true, Quiesced: false, QuiescedKnown: true}
	r.peers.paths = [2]PathView{{Up: true, Heard: true, Ago: 120 * time.Millisecond}, {Up: true, Heard: true, Ago: 300 * time.Millisecond}}
	r.settle()
	ps := r.n.Pair()
	if ps.Peer.Role != "active" || ps.Peer.Quiesced != "no" || ps.Quiesced {
		t.Errorf("%+v", ps)
	}
	if len(ps.Peer.Paths) != 2 || ps.Peer.Paths[0].Name != "link" || !ps.Peer.Paths[0].Up || ps.Peer.Paths[0].HeardAgoMS == nil || *ps.Peer.Paths[0].HeardAgoMS != 120 ||
		ps.Peer.Paths[1].Name != "second" || *ps.Peer.Paths[1].HeardAgoMS != 300 {
		t.Errorf("%+v", ps.Peer.Paths)
	}
	if ps.Switchover.State != "idle" || ps.Switchover.Since != nil {
		t.Errorf("%+v", ps.Switchover)
	}
	// a quiesced peer, and an older peer that does not say
	r.peers.p.Quiesced = true
	if ps := r.n.Pair(); ps.Peer.Quiesced != "yes" {
		t.Errorf("%+v", ps.Peer)
	}
	r.peers.p.QuiescedKnown = false
	if ps := r.n.Pair(); ps.Peer.Quiesced != "unknown" {
		t.Errorf("an older peer says nothing of it: %+v", ps.Peer)
	}
}

func TestThePairStatusSaysUnknownForAPeerThatIsNotHeard(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = Peer{}
	r.peers.paths = [2]PathView{{Heard: true, Ago: 40 * time.Second}, {}}
	r.settle()
	ps := r.n.Pair()
	if ps.Peer.Role != "unknown" || ps.Peer.Quiesced != "unknown" {
		t.Errorf("what a silent peer last said is not reported: %+v", ps.Peer)
	}
	if ps.Peer.Paths[0].Up || ps.Peer.Paths[0].HeardAgoMS == nil || *ps.Peer.Paths[0].HeardAgoMS != 40000 || ps.Peer.Paths[1].HeardAgoMS != nil {
		t.Errorf("a path never heard has no age: %+v", ps.Peer.Paths)
	}
	// a promoting peer is not yet the active node: unknown
	r.peers.p = Peer{OnLink: true, Role: Promoting, QuiescedKnown: true}
	if ps := r.n.Pair(); ps.Peer.Role != "unknown" {
		t.Errorf("%+v", ps.Peer)
	}
}

func TestThePairStatusTellsThatThisNodeIsQuiescedAndItsHeartbeatSaysSo(t *testing.T) {
	r := newRig(t, 1)
	q := false
	r.n.Quiesced = func() bool { return q }
	r.peers.p = seenStandby()
	r.settle()
	if r.n.Pair().Quiesced || r.n.State().Quiesced {
		t.Fatal("quiesced before it was")
	}
	q = true
	_ = r.step(time.Second)
	if !r.n.Pair().Quiesced || !r.n.State().Quiesced {
		t.Errorf("%+v %+v", r.n.Pair(), r.n.State())
	}
	q = false
	_ = r.step(time.Second)
	if r.n.State().Quiesced {
		t.Error("resumed, but the heartbeat still says quiesced")
	}
}

func TestThePairStatusFollowsASwitchover(t *testing.T) {
	r := newRig(t, 1)
	r.peers.p = seenStandby()
	r.settle()
	_ = r.step(switchCooldown + time.Second)
	if err := r.n.RequestSwitchover(); err != nil {
		t.Fatal(err)
	}
	asked := r.now
	ps := r.n.Pair()
	if ps.Switchover.State != "in_progress" || ps.Switchover.Since == nil || !ps.Switchover.Since.Equal(asked) {
		t.Fatalf("%+v", ps.Switchover)
	}
	// the standby stops being ready: the request ends unanswered, which is a switchover that failed (and is said for a while)
	p := seenStandby()
	p.Ready = false
	r.peers.p = p
	_ = r.step(switchoverWait + time.Second)
	ps = r.n.Pair()
	if ps.Switchover.State != "failed" || ps.Switchover.Since == nil {
		t.Fatalf("%+v", ps.Switchover)
	}
	_ = r.step(noticeFor + time.Second)
	if r.n.Pair().Switchover.State != "idle" {
		t.Errorf("a failed switchover stays for ever: %+v", r.n.Pair().Switchover)
	}
	// one that works: in progress, then idle with the change noted
	r.peers.p = seenStandby()
	if err := r.n.RequestSwitchover(); err != nil {
		t.Fatal(err)
	}
	_ = r.step(6 * time.Second)
	ps = r.n.Pair()
	if ps.Switchover.State != "idle" || ps.LastChange == nil || !strings.Contains(ps.LastChange.Reason, "switchover") {
		t.Errorf("%+v %+v", ps.Switchover, ps.LastChange)
	}
}

func TestThePairStatusNotesTheLastChangeOfRole(t *testing.T) {
	r := newRig(t, 1)
	if r.n.Pair().LastChange != nil {
		t.Error("a change that did not happen")
	}
	r.peers.p = seenStandby()
	r.settle() // the lower id takes the role from a standby
	ps := r.n.Pair()
	if r.n.State().Role != Active || ps.LastChange == nil || ps.LastChange.Reason == "" || !ps.LastChange.Time.Equal(r.now) {
		t.Fatalf("%+v", ps.LastChange)
	}
	// the peer is active with a higher term: this node steps down
	r.peers.p = Peer{OnLink: true, OnSecond: true, Role: Active, Term: 9, Gateway: true, GatewayKnown: true, Ready: true, Fresh: true}
	_ = r.step(time.Second)
	ps = r.n.Pair()
	if r.n.State().Role != Standby || ps.LastChange == nil || !strings.Contains(ps.LastChange.Reason, "higher term") {
		t.Errorf("%+v", ps.LastChange)
	}
	// it is JSON the status file can carry, with the keys the reader expects
	b, err := json.Marshal(ps)
	if err != nil || !strings.Contains(string(b), `"last_change"`) {
		t.Errorf("%v %s", err, b)
	}
}

func ptrMS(n int64) *int64 { return &n }

func TestThePairStatusIsPublishedInTheStatusFileAndReadBack(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // like the service's folder
		t.Fatal(err)
	}
	now := time.Now()
	since := now.Add(-time.Minute).UTC()
	want := PairStatus{Quiesced: true, Peer: PairPeer{Role: "standby", Quiesced: "no", Paths: []PairPath{{Name: "link", Up: true, HeardAgoMS: ptrMS(100)}, {Name: "second", Up: false}}},
		Switchover: PairSwitch{State: "failed", Since: &since}, LastChange: &PairChange{Time: since, Reason: "this node became active: the peer is silent and was fenced"}}
	sf := &StatusFile{Path: filepath.Join(d, "status.json"), Now: func() time.Time { return now }, State: func() State { return State{Role: Active, Term: 4} },
		Pair: func() *PairStatus { return &want }}
	if err := sf.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	// read two seconds later: the age of the last heartbeat is what the file said plus the age of the file
	ns, _, err := ReadNode(sf.Path, now.Add(2*time.Second), os.Geteuid())
	if err != nil || ns.Role != "active" || ns.Term != 4 || ns.Pair == nil {
		t.Fatalf("%v %+v", err, ns)
	}
	got := *ns.Pair
	if !got.Quiesced || got.Peer.Role != "standby" || got.Peer.Quiesced != "no" || len(got.Peer.Paths) != 2 || *got.Peer.Paths[0].HeardAgoMS != 2100 || got.Peer.Paths[1].HeardAgoMS != nil ||
		got.Switchover.State != "failed" || got.Switchover.Since == nil || !got.Switchover.Since.Equal(since) || got.LastChange == nil || got.LastChange.Reason != want.LastChange.Reason {
		t.Errorf("%+v", got)
	}
	// a role that is not fresh is not one, and neither is the pair
	ns, _, err = ReadNode(sf.Path, now.Add(MaxRoleAge+time.Second), os.Geteuid())
	if err != nil || ns.Role != "unknown" || ns.Pair != nil {
		t.Errorf("%v %+v", err, ns)
	}
	// a file of an older service has no pair: not an error, not a made-up one
	old := writeStatusIn(t, d, `{"time":"`+now.UTC().Format(time.RFC3339Nano)+`","conditions":[],"role":"standby","term":1}`)
	ns, _, err = ReadNode(old, now, os.Geteuid())
	if err != nil || ns.Role != "standby" || ns.Pair != nil {
		t.Errorf("%v %+v", err, ns)
	}
}

func writeStatusIn(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "old.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // like the service's file
		t.Fatal(err)
	}
	return p
}

func TestAPairStatusThatIsNotRightIsRefused(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // like the service's folder
		t.Fatal(err)
	}
	now := time.Now()
	ts := now.UTC().Format(time.RFC3339Nano)
	const okPeer = `"peer":{"role":"standby","quiesced":"no","paths":[{"name":"link","up":true,"last_heard_ms":5}]}`
	const idle = `"switchover":{"state":"idle"}`
	doc := func(pair string) string {
		return `{"time":"` + ts + `","conditions":[],"role":"standby","term":1,"pair":` + pair + `}`
	}
	if _, _, err := ReadNode(writeStatusIn(t, d, doc(`{"quiesced":false,`+okPeer+`,`+idle+`}`)), now, os.Geteuid()); err != nil {
		t.Fatalf("the good one: %v", err)
	}
	for name, pair := range map[string]string{
		"an unknown field":                    `{"quiesced":false,` + okPeer + `,` + idle + `,"x":1}`,
		"a role of nothing":                   `{"quiesced":false,"peer":{"role":"king","quiesced":"no","paths":[]},` + idle + `}`,
		"quiesced maybe":                      `{"quiesced":false,"peer":{"role":"standby","quiesced":"maybe","paths":[]},` + idle + `}`,
		"three paths":                         `{"quiesced":false,"peer":{"role":"standby","quiesced":"no","paths":[{"name":"link","up":true},{"name":"second","up":true},{"name":"link","up":true}]},` + idle + `}`,
		"a path of another name":              `{"quiesced":false,"peer":{"role":"standby","quiesced":"no","paths":[{"name":"third","up":true}]},` + idle + `}`,
		"a path twice":                        `{"quiesced":false,"peer":{"role":"standby","quiesced":"no","paths":[{"name":"link","up":true},{"name":"link","up":true}]},` + idle + `}`,
		"a negative age":                      `{"quiesced":false,"peer":{"role":"standby","quiesced":"no","paths":[{"name":"link","up":true,"last_heard_ms":-1}]},` + idle + `}`,
		"an age of ages":                      `{"quiesced":false,"peer":{"role":"standby","quiesced":"no","paths":[{"name":"link","up":true,"last_heard_ms":99999999999999999}]},` + idle + `}`,
		"a switchover of nothing":             `{"quiesced":false,` + okPeer + `,"switchover":{"state":"later"}}`,
		"a switchover under way with no time": `{"quiesced":false,` + okPeer + `,"switchover":{"state":"in_progress"}}`,
		"an idle switchover with a time":      `{"quiesced":false,` + okPeer + `,"switchover":{"state":"idle","since":"` + ts + `"}}`,
		"a reason that is a book":             `{"quiesced":false,` + okPeer + `,` + idle + `,"last_change":{"time":"` + ts + `","reason":"` + strings.Repeat("x", 400) + `"}}`,
		"a change with no time":               `{"quiesced":false,` + okPeer + `,` + idle + `,"last_change":{"reason":"x"}}`,
		"null":                                `null`,
	} {
		_, _, err := ReadNode(writeStatusIn(t, d, doc(pair)), now, os.Geteuid())
		if name == "null" { // a file with "pair": null says nothing of the pair
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAnUnchangedPairIsNotWrittenAgainForTheAgeOfAHeartbeatAlone(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // like the service's folder
		t.Fatal(err)
	}
	now := time.Now()
	ago := int64(100)
	sf := &StatusFile{Path: filepath.Join(d, "status.json"), Now: func() time.Time { return now },
		Pair: func() *PairStatus {
			return &PairStatus{Peer: PairPeer{Role: "standby", Quiesced: "no", Paths: []PairPath{{Name: "link", Up: true, HeardAgoMS: &ago}}}, Switchover: PairSwitch{State: "idle"}}
		}}
	if err := sf.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(sf.Path)
	now = now.Add(100 * time.Millisecond)
	ago = 400 // only the age of a heartbeat moved
	if err := sf.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(sf.Path); string(again) != string(first) {
		t.Error("the file was written again for the age of a heartbeat: that is a sync of a disk at every step")
	}
}

func TestAReasonWithHiddenControlCharactersIsRefused(t *testing.T) {
	for _, r := range []string{"a" + string(rune(0x202e)) + "b", "a" + string(rune(0x85)) + "b", "a" + string(rune(0x2066)) + "b"} {
		if err := checkPair(&PairStatus{Peer: PairPeer{Role: "unknown", Quiesced: "unknown"}, Switchover: PairSwitch{State: "idle"},
			LastChange: &PairChange{Time: time.Now(), Reason: r}}); err == nil {
			t.Errorf("%q accepted", r)
		}
	}
}
