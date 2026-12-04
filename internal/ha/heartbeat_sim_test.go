// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"container/heap"
	"math/rand"
	"testing"
	"time"
)

// An honest pair under latency, jitter and loss: the paths stay alive, and never both at once.
type hbev struct {
	at   time.Duration
	kind int // 0 tick, 1 deliver
	node int
	path Path
	msg  []byte
}
type hbq []*hbev

func (q hbq) Len() int            { return len(q) }
func (q hbq) Less(i, j int) bool  { return q[i].at < q[j].at }
func (q hbq) Swap(i, j int)       { q[i], q[j] = q[j], q[i] }
func (q *hbq) Push(x interface{}) { *q = append(*q, x.(*hbev)) }
func (q *hbq) Pop() interface{}   { o := *q; n := len(o); x := o[n-1]; *q = o[:n-1]; return x }

type hbResult struct{ pathDownMs, bothDownMs, flaps int }

func simulateHB(seed int64, interval, deadT, oneWay, netJitter, tickJitter time.Duration, loss float64, run time.Duration) hbResult {
	rng := rand.New(rand.NewSource(seed)) //nolint:gosec // a simulation
	tr := [2]*Tracker{}
	tr[0], _ = NewTracker(1, key, 100, deadT)
	tr[1], _ = NewTracker(2, key, 200, deadT)
	q := &hbq{}
	phase := [2]time.Duration{0, time.Duration(rng.Int63n(int64(interval)))}
	k := [2]int{1, 1}
	for n := 0; n < 2; n++ {
		heap.Push(q, &hbev{at: phase[n] + interval, kind: 0, node: n})
	}
	var res hbResult
	sample := time.Millisecond
	nextSample := 5 * deadT // warm up
	prev := [2]bool{true, true}
	for q.Len() > 0 {
		e := heap.Pop(q).(*hbev)
		if e.at > run {
			break
		}
		for nextSample <= e.at {
			p := tr[0].Peer(now0.Add(nextSample))
			cur := [2]bool{p.OnLink, p.OnSecond}
			for i := 0; i < 2; i++ {
				if !cur[i] {
					res.pathDownMs++
				}
				if prev[i] && !cur[i] {
					res.flaps++
				}
			}
			if !cur[0] && !cur[1] {
				res.bothDownMs++
			}
			prev = cur
			nextSample += sample
		}
		now := now0.Add(e.at)
		switch e.kind {
		case 0:
			n := e.node
			for _, p := range []Path{PathLink, PathSecond} {
				m := tr[n].BuildFor(p, state(Standby, 1), now)
				if rng.Float64() < loss {
					continue
				}
				d := oneWay + time.Duration(rng.Int63n(int64(netJitter)+1))
				heap.Push(q, &hbev{at: e.at + d, kind: 1, node: 1 - n, path: p, msg: m})
			}
			k[n]++
			// time.Ticker: ticks at phase + k*I, each one possibly late by scheduling jitter (no drift)
			heap.Push(q, &hbev{at: phase[n] + time.Duration(k[n])*interval + time.Duration(rng.Int63n(int64(tickJitter)+1)), kind: 0, node: n})
		case 1:
			_ = tr[e.node].Receive(e.path, e.msg, now)
		}
	}
	return res
}

const hbJitterNet, hbJitterTick = 10 * time.Millisecond, 20 * time.Millisecond

func TestHonestPathsStayAliveUnderLatencyJitterAndLoss(t *testing.T) {
	I := 100 * time.Millisecond
	for _, c := range []struct {
		div        int
		loss       float64
		noPathDown bool // no path is ever down
	}{{5, 0, true}, {5, 0.01, true}, {6, 0.05, false}} {
		var tot hbResult
		for s := int64(1); s <= 8; s++ {
			r := simulateHB(s, I, time.Duration(c.div)*I, 5*time.Millisecond, hbJitterNet, hbJitterTick, c.loss, 3*time.Minute)
			tot.pathDownMs += r.pathDownMs
			tot.bothDownMs += r.bothDownMs
		}
		if tot.bothDownMs != 0 || c.noPathDown && tot.pathDownMs != 0 {
			t.Errorf("dead = %d intervals, loss %.0f%%: %+v", c.div, c.loss*100, tot)
		}
	}
}

// The recording of an earlier process of the peer that echoes this process is not taken over a newer proven epoch, however its echo is dated.
func TestARecordingOfAnEarlierProcessIsNotTakenInTheWindowAfterARestart(t *testing.T) {
	at := func(s float64) time.Time { return now0.Add(time.Duration(s * float64(time.Second))) }
	a, _ := NewTracker(1, key, 100, dead)
	p1, _ := NewTracker(2, key, 200, dead)
	handshake(t, a, state(Standby, 7), p1, state(Active, 7), at(0))
	m0 := a.Build(state(Standby, 7), at(0.5)) // held by an attacker
	m1 := a.Build(state(Standby, 7), at(1.0))
	must(t, p1.Receive(PathLink, m1, at(1.0)))
	r1 := p1.Build(state(Active, 7), at(1.0)) // recorded; the process then dies
	p2, _ := NewTracker(2, key, 300, dead)
	must(t, p2.Receive(PathLink, m0, at(1.1)))
	must(t, a.Receive(PathLink, p2.Build(state(Standby, 8), at(1.1)), at(1.1)))
	_ = a.Build(state(Standby, 7), at(2.0))
	if err := a.Receive(PathLink, r1, at(2.6)); err == nil {
		t.Errorf("an earlier process of the peer replaced the newer one: %+v", a.Peer(at(2.6)))
	}
}

// An echo of a heartbeat number this node never sent in this process (the same epoch reused) proves nothing.
func TestAnEchoOfAHeartbeatThisProcessNeverSentProvesNothing(t *testing.T) {
	at := func(s float64) time.Time { return now0.Add(time.Duration(s * float64(time.Second))) }
	a1, _ := NewTracker(1, key, 100, dead)
	b, _ := NewTracker(2, key, 200, dead)
	for i := 0; i < 50; i++ {
		_ = a1.Build(state(Standby, 1), at(0))
	}
	must(t, b.Receive(PathLink, a1.Build(state(Standby, 1), at(0)), at(0)))
	rec := b.Build(state(Active, 1), at(0))
	a2, _ := NewTracker(1, key, 100, dead) // the same epoch again
	_ = a2.Build(state(Standby, 1), at(100))
	_ = a2.Receive(PathLink, rec, at(100))
	if p := a2.Peer(at(101)); p.OnLink {
		t.Errorf("an old recording is alive: %+v", p)
	}
}
