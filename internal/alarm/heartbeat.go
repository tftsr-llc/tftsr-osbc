// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// A heartbeat is an event of its own that goes to a channel every so often, whatever the channel's severity floor, and is not an alarm: it is not
// queued (a heartbeat that waited out an outage and arrived late would say the SBC is alive when it was not), not numbered, not kept. It does two
// things. The receiver that stops getting it knows the SBC, or the path to the receiver, is down (a dead-man switch; an SBC that is silent cannot
// raise an alarm about itself). And a channel that nothing else has used for days, because only critical alarms go there, is found broken when
// the heartbeat fails, not when the first critical alarm needs it.

// Bounds of the interval, in seconds.
const (
	MinHeartbeat = 30
	MaxHeartbeat = 86400
	// heartbeatMisses is how many heartbeats in a row a channel fails before the alarm is raised: one lost is no reason to wake anyone.
	heartbeatMisses = 2
)

// HeartbeatEvent is the event a channel is given as a heartbeat.
func HeartbeatEvent(host string, every time.Duration, now time.Time) Event {
	now = now.UTC()
	return Event{Kind: "heartbeat", Time: now, Alarm: Alarm{
		ID: "heartbeat", Severity: Info, Raised: now, Updated: now, Sent: now,
		Title:  fmt.Sprintf("Heartbeat: %s is running and this channel works", host),
		Detail: fmt.Sprintf("every %d seconds", int64(every/time.Second)),
	}}
}

// lockedSink makes the use of a sink one at a time: the delivery of alarms and the heartbeat share the connection of the channel. It takes the
// turn with the caller's context (a wait ends when the service stops), and gives the send its own time limit from the moment the turn comes, so
// the time spent waiting for the other does not count against it.
type lockedSink struct {
	sem   chan struct{}
	inner Sink
}

func newLockedSink(inner Sink) *lockedSink {
	return &lockedSink{sem: make(chan struct{}, 1), inner: inner}
}

func (l *lockedSink) Send(ctx context.Context, ev Event) error {
	select {
	case l.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-l.sem }()
	sctx, cancel := context.WithTimeout(ctx, sendTimeout+dialTimeout)
	defer cancel()
	return l.inner.Send(sctx, ev)
}

// timesItself says a sink sets its own time limit for a send (the callers then do not).
func (l *lockedSink) timesItself() {}

type selfTimed interface{ timesItself() }

// isSelfTimed looks through the severity floor.
func isSelfTimed(s Sink) bool {
	if f, ok := s.(*filtered); ok {
		s = f.inner
	}
	_, ok := s.(selfTimed)
	return ok
}

// wrapSink returns the sink alarms go to (with the severity floor) and the one the heartbeat goes to (without it); they share one lock.
func wrapSink(raw Sink, min Severity) (alarms, heartbeat Sink) {
	l := newLockedSink(raw)
	if min == Info || min == "" {
		return l, l
	}
	return &filtered{inner: l, min: min}, l
}

type heartbeater struct {
	e    *Engine
	c    Channel
	host string
	logf func(string, ...any)

	misses  int
	failing bool
}

func (h *heartbeater) send(ctx context.Context) error {
	ev := HeartbeatEvent(h.host, h.c.HeartbeatEvery, time.Now())
	if isSelfTimed(h.c.Heartbeat) {
		return h.c.Heartbeat.Send(ctx, ev)
	}
	sctx, cancel := context.WithTimeout(ctx, sendTimeout+dialTimeout)
	defer cancel()
	return h.c.Heartbeat.Send(sctx, ev)
}

// ClearStaleHeartbeats ends the alarm of a heartbeat that no channel sends any more (the interval was set to 0, or the channel was renamed or taken
// out): nothing else would clear what an earlier start raised.
func ClearStaleHeartbeats(e *Engine, channels []Channel, logf func(string, ...any)) {
	live := map[string]bool{}
	for _, c := range channels {
		if c.Heartbeat != nil && c.HeartbeatEvery > 0 {
			live[c.Name+":heartbeat"] = true
		}
	}
	for _, a := range e.Active() {
		if a.ID == "alarm.delivery.failing" && strings.HasSuffix(a.Key, ":heartbeat") && !live[a.Key] {
			if err := e.Clear(a.ID, a.Key); err != nil {
				logf("the alarm %s of a heartbeat that is no longer sent could not be cleared: %v", a.Key, err)
			}
		}
	}
}

// once sends one heartbeat and keeps the account: the alarm for the channel's heartbeat ("<name>:heartbeat") is raised at the second miss in a
// row and ends at the first heartbeat that is taken. A heartbeat that failed because the service is stopping is no miss.
func (h *heartbeater) once(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	err := h.send(ctx)
	key := h.c.Name + ":heartbeat"
	switch {
	case err == nil:
		h.misses = 0
		// the alarm may be one raised before a restart: it is the engine's record, not this runner's memory, that says whether it is there
		if h.failing || hasActive(h.e, "alarm.delivery.failing", key) {
			h.failing = false
			h.logf("the heartbeat to the channel %s is taken again", h.c.Name)
			if cerr := h.e.Clear("alarm.delivery.failing", key); cerr != nil {
				h.logf("the alarm for the heartbeat of the channel %s could not be cleared: %v", h.c.Name, cerr)
			}
		}
	case ctx.Err() != nil:
	default:
		h.misses++
		if h.misses >= heartbeatMisses && !h.failing {
			h.logf("the heartbeat to the channel %s fails: %v", h.c.Name, err)
			if rerr := h.e.Raise("alarm.delivery.failing", key, err.Error()); rerr != nil {
				h.logf("the alarm for the heartbeat of the channel %s could not be raised (it is tried again at the next miss): %v", h.c.Name, rerr)
			} else {
				h.failing = true
			}
		}
	}
}

// RunHeartbeat sends the channel's heartbeat every c.HeartbeatEvery until ctx ends; the first one goes out a few seconds after the start, so a
// channel that is wrong from the start is found at once.
func RunHeartbeat(ctx context.Context, e *Engine, c Channel, host string, logf func(string, ...any)) {
	if c.Heartbeat == nil || c.HeartbeatEvery <= 0 {
		return
	}
	h := &heartbeater{e: e, c: c, host: host, logf: logf}
	first := 5 * time.Second
	if c.HeartbeatEvery < first {
		first = c.HeartbeatEvery
	}
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		h.once(ctx)
		t.Reset(c.HeartbeatEvery)
	}
}
