// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package siprec

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// A switchover with both nodes up, in the order of the lab: the calls are taken over, they are recorded on the new node, and then the recording client of the old
// node hears that it is the standby. What it does then must not end the recordings of the new node: whatever the old node's relay writes to the session database
// has the new node's relay read the session again, without the copies made there (the relay takes a call that came from the other node for the other node's).
func TestTheOldNodeDoesNotSilenceTheRecordingsOfTheNewOne(t *testing.T) {
	if !rig(t) {
		return
	}
	one, two := bothNodes(t)
	old1, old2 := udp(t), udp(t)
	oldAddr, oldInvites := recorderServer(t, old1, old2)
	oldSvc, oldMedia := pairService(one, oldAddr)
	var gaveUp atomic.Bool
	oldMedia.Left = gaveUp.Load
	calls := []*rigCall{newRigCall(t, one, "plain", false), newRigCall(t, one, "secure", true)}
	for _, c := range calls {
		c.talk(10)
		c.intact(t)
		if st, err := oldSvc.Start(context.Background(), c.request()); err != nil || !st.Recording {
			t.Fatalf("%+v %v: %v", st, err, st.why)
		}
	}
	time.Sleep(500 * time.Millisecond)

	type copied struct{ caller, callee *net.UDPConn }
	recorded := map[string]copied{}
	for _, c := range calls {
		c.at = net.IPv4(127, 0, 0, 2) // the takeover
		c.talk(20)
		c.intact(t)
		r := copied{udp(t), udp(t)}
		addr, _ := recorderServer(t, r.caller, r.callee)
		if st, err := rigService(two, addr).Start(context.Background(), c.request()); err != nil || !st.Recording {
			t.Fatalf("%+v %v: %v", st, err, st.why)
		}
		recorded[c.id] = r
	}
	still := func(when string) {
		t.Helper()
		for _, c := range calls {
			r := recorded[c.id]
			drain(r.caller)
			drain(r.callee)
			c.talk(20)
			c.intact(t)
			if !c.callerIsSecure && !expect(t, r.caller, 0xA1, time.Second) || !expect(t, r.callee, 0xB2, time.Second) {
				t.Errorf("%s: the recording of the call %s gets nothing", when, c.id)
			}
		}
	}
	still("before the old node is told")

	gaveUp.Store(true)
	before := portsAt(t, "127.0.0.1")
	w := &Watcher{Svc: oldSvc, Standby: gaveUp.Load}
	w.Tick(context.Background())
	time.Sleep(time.Second)
	still("after the old node was told")
	if n := len(oldSvc.Active()); n != 0 {
		t.Errorf("the old node still has %d recordings", n)
	}
	if n := strings.Count(strings.Join(oldInvites(), ""), "\nCSeq: 2 BYE"); n != len(calls) {
		t.Errorf("the recording server got %d BYEs of the old node, want %d", n, len(calls))
	}
	// what is left on the old node: the copies, with their ports, as long as its relay has the calls. Nothing comes to them there.
	if n := portsAt(t, "127.0.0.1"); n != before {
		t.Errorf("the old relay has %d ports, %d before", n, before)
	}

	// The calls come back before the old relay has forgotten them: the old copies go when the calls are recorded again.
	gaveUp.Store(false)
	drain(old1)
	drain(old2)
	for _, c := range calls {
		c.at = nil
		c.talk(20)
		c.intact(t)
		r1, r2 := udp(t), udp(t)
		addr, _ := recorderServer(t, r1, r2)
		oldSvc.Group.Servers = []string{addr}
		if st, err := oldSvc.Start(context.Background(), c.request()); err != nil || !st.Recording {
			t.Fatalf("%+v %v: %v", st, err, st.why)
		}
		drain(old2)
		c.talk(20)
		c.intact(t)
		if !expect(t, r2, 0xB2, time.Second) || expect(t, old2, 0xB2, 200*time.Millisecond) {
			t.Errorf("%s: back at the old node: not recorded, or the old copy goes on beside the new one", c.id)
		}
	}
}

func pairService(ng *relay.Client, server string) (*Service, *Subscriber) {
	svc, media := rigService(ng, server), rigMedia(ng)
	svc.Group.Dialer.(*UDPDialer).Media = media
	return svc, media
}

// portsAt counts the media ports at one address (ports gives the address with the most).
func portsAt(t *testing.T, addr string) int {
	t.Helper()
	b, err := os.ReadFile("/proc/net/udp")
	if err != nil {
		t.Fatal(err)
	}
	ip, n := net.ParseIP(addr).To4(), 0
	for _, l := range strings.Split(string(b), "\n") {
		var port int
		if f := strings.Fields(l); len(f) > 1 && strings.HasPrefix(f[1], fmt.Sprintf("%02X%02X%02X%02X:", ip[3], ip[2], ip[1], ip[0])) {
			if _, err := fmt.Sscanf(f[1][9:], "%X", &port); err == nil && port >= rigPortMin && port <= rigPortMax {
				n++
			}
		}
	}
	return n
}

// Something else has the old node write the call: the new relay reads it again without the copies (or does not, when it knows that the call is its own). The client of
// the new node sees it and records the call again. The audio of the call is whole.
func TestARecordingThatTheOldNodesWriteEndedIsMadeAgain(t *testing.T) {
	if !rig(t) {
		return
	}
	ctx := context.Background()
	one, two := bothNodes(t)
	c := newRigCall(t, one, "plain", false)
	c.talk(10)
	c.intact(t)
	time.Sleep(300 * time.Millisecond)
	c.at = net.IPv4(127, 0, 0, 2)
	c.talk(20)
	c.intact(t)
	r1, r2 := udp(t), udp(t)
	addr, _ := recorderServer(t, r1, r2)
	svc, media := pairService(two, addr)
	w := &Watcher{Svc: svc, Pending: func(context.Context) ([]Pending, error) { return []Pending{{CallID: c.id, FromTag: "ft"}}, nil }, Find: func(context.Context, string) (Request, error) { return c.request(), nil }}
	w.Tick(ctx)
	if st := svc.Active(); len(st) != 1 || !st[0].Recording {
		t.Fatalf("%+v", st)
	}
	w.CheckCopies(ctx, media.Broken)
	c.talk(100)
	c.intact(t)
	w.CheckCopies(ctx, media.Broken)
	if n, _ := w.NotRecorded(); n != 0 {
		t.Fatal("a recording that gets its audio is taken for a broken one")
	}
	_, _ = one.Do(ctx, map[string]any{"command": "unsubscribe", "call-id": c.id, "to-tag": "no such leg"})
	_, err := one.Do(ctx, map[string]any{"command": "create", "call-id": c.id, "from-tag": "another", "transport-protocol": "RTP/AVP", "media": []any{map[string]any{"type": "audio", "codec": []any{"PCMU"}}}})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	c.talk(20)
	c.intact(t)
	w.CheckCopies(ctx, media.Broken)
	n, e := w.NotRecorded()
	t.Logf("%d not recorded after the write, %d emergency calls", n, e)
	w.Tick(ctx)
	drain(r1)
	drain(r2)
	c.talk(20)
	c.intact(t)
	if !expect(t, r1, 0xA1, time.Second) || !expect(t, r2, 0xB2, time.Second) {
		t.Error("the call is not recorded again")
	}
	if n, _ := w.NotRecorded(); n != 0 {
		t.Errorf("%d not recorded", n)
	}
}

// What the relay says of copies in every state of a call, by both ways of making them: hold and silence are no fault, a copy that is gone or sends nothing is.
func TestTheRelayTellsABrokenCopyFromAQuietCall(t *testing.T) {
	if !rig(t) {
		return
	}
	ctx := context.Background()
	ng, _, _ := node(t, 0)
	for _, way := range []string{legPlain, legsOwn} {
		c := newRigCall(t, ng, "states-"+way, false)
		c.talk(10)
		c.intact(t)
		r1, r2 := udp(t), udp(t)
		addr, _ := recorderServer(t, r1, r2)
		svc, media := plainService(ng, addr)
		media.Pair = way == legsOwn
		if st, err := svc.Start(ctx, c.request()); err != nil || !st.Recording {
			t.Fatalf("%+v %v: %v", st, err, st.why)
		}
		look := func(what string, broken bool) {
			t.Helper()
			if got, err := media.Broken(ctx); err != nil || (len(got) == 1) != broken {
				t.Errorf("%s, %s: %v %v", way, what, got, err)
			}
		}
		negotiate := func(direction string) {
			t.Helper()
			for _, cmd := range []map[string]any{
				{"command": "offer", "call-id": c.id, "from-tag": "ft", "to-tag": "tt", "ICE": "remove", "sdp": strings.Replace(sdpFor(port(c.caller)), "sendrecv", direction, 1)},
				{"command": "answer", "call-id": c.id, "from-tag": "ft", "to-tag": "tt", "ICE": "remove", "sdp": strings.Replace(sdpFor(port(c.callee)), "sendrecv", direction, 1)},
			} {
				if _, err := ng.Do(ctx, cmd); err != nil {
					t.Fatal(err)
				}
			}
		}
		look("the first look", false)
		look("silence", false)
		c.talk(100)
		c.intact(t)
		look("both speak", false)
		for i := 0; i < 100; i++ {
			send(c.caller, c.packet(c.sentA, 0xA1), c.forCaller)
			c.sentA++
			time.Sleep(2 * time.Millisecond)
		}
		c.intact(t)
		look("one speaks", false)
		negotiate("inactive")
		for i := 0; i < 100; i++ { // endpoints that send all the same
			send(c.caller, c.packet(c.sentA+i, 0xA1), c.forCaller)
			send(c.callee, c.packet(c.sentB+i, 0xB2), c.forCallee)
			time.Sleep(2 * time.Millisecond)
		}
		look("hold", false)
		negotiate("sendrecv")
		drain(c.caller)
		drain(c.callee)
		c.sentA, c.sentB, c.lastAtA, c.lastAtB = 1000, 1000, 999, 999
		c.talk(100)
		c.intact(t)
		look("after the hold", false)

		var tag string
		for k := range media.open {
			tag = k
		}
		if way == legsOwn {
			if _, err := ng.Do(ctx, map[string]any{"command": "create answer", "call-id": c.id, "from-tag": tag + "-1", "flags": fixedAddress, "sdp": strings.Replace(sdpFor(port(r1)), "sendrecv", "inactive", 1)}); err != nil {
				t.Fatal(err)
			}
			c.talk(100)
			c.intact(t)
			look("a copy that sends nothing", true)
		}
		if _, err := ng.Do(ctx, map[string]any{"command": "unsubscribe", "call-id": c.id, "to-tag": legTags(tag)[0]}); err != nil {
			t.Fatal(err)
		}
		look("a copy that is gone", true)
		if _, err := ng.Do(ctx, map[string]any{"command": "delete", "call-id": c.id, "from-tag": "ft", "delete-delay": 0}); err != nil {
			t.Fatal(err)
		}
		look("the call has ended", false)
	}
}
