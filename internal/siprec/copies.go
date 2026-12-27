// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"time"
)

// A recording can lose its audio while its session at the recording server stands: the relay reads a call again from the session database, without the copies made
// since, or sends a copy nowhere. Nothing tells the client, so it looks (Subscriber.Broken), ends what is broken, and has the call recorded again (Watcher.CheckCopies).

const (
	// maxLooked is the most copies a look asks the relay about: those that were not looked at for the longest time.
	maxLooked = 500
	// heardPackets is how many packets of a side the other side must have got, with none of them copied, before the copy is taken for a silent one: a second of audio.
	heardPackets = 50
)

// HoldsAddress says whether this host has the address of host:port. The virtual address of a pair is only at the active node. (A socket that is connected to an address
// of the host itself has that address too. Nothing is sent.)
func HoldsAddress(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	ip := net.ParseIP(host)
	if err != nil || ip == nil {
		return true // it names no address: nothing says that the node has not got it
	}
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: 9})
	if err != nil {
		return false
	}
	defer func() { _ = c.Close() }()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	return ok && la.IP.Equal(ip)
}

// streamCount is the packets of one audio stream of a side at a look: those the side sent, those of them the other side got, and those the recording server got.
type streamCount struct{ sent, passed, copied int64 }

// silent says whether the stream went on since the look before with nothing of it copied, and which look the next one is compared with: as long as nothing is copied
// the same one, so that a call that speaks little is noticed too. A side that the other does not hear (hold), or that sends nothing (silence suppression, a call with
// no audio yet), says nothing about the copy.
func (now streamCount) silent(before streamCount) (bool, streamCount) {
	sent, passed, copied := now.sent-before.sent, now.passed-before.passed, now.copied-before.copied
	if sent < 0 || passed < 0 || copied != 0 {
		return false, now
	}
	return min(sent, passed) >= heardPackets, before
}

// Broken gives the copies that stand and carry nothing, by their tags, with the reason: the relay does not have them any more, or a side of the call is heard by the
// other and not copied. What it found before an error is given too.
func (s *Subscriber) Broken(ctx context.Context) (map[string]string, error) {
	s.mu.Lock()
	standing := map[string]*copyState{}
	for tag, st := range s.open {
		if st.stands {
			standing[tag] = st
		}
	}
	s.looks++
	look := s.looks
	tags := slices.SortedFunc(maps.Keys(standing), func(a, b string) int { return cmp.Compare(standing[a].looked, standing[b].looked) })
	tags = tags[:min(len(tags), maxLooked)]
	for _, tag := range tags {
		standing[tag].looked = look
	}
	s.mu.Unlock()
	out := map[string]string{}
	for _, tag := range tags {
		st := standing[tag]
		now, why, err := s.count(ctx, tag, st)
		switch {
		case errors.Is(err, ErrNoSession):
			continue // the call has ended, or has no media
		case err != nil:
			return out, err // the relay does not answer: nothing is known of the others either
		case why != "":
			out[tag] = why
			continue
		}
		if len(now) != len(st.counts) { // the first look, or the call has other streams now
			st.counts = now
			continue
		}
		for i := range now {
			silent := false
			if silent, st.counts[i] = now[i].silent(st.counts[i]); silent {
				out[tag] = "the media relay sends the recording server nothing of the call's audio"
			}
		}
	}
	return out, nil
}

// audioPackets are the packets in and out of each audio stream of a leg (the RTP, not the RTCP).
func audioPackets(leg map[string]any) (in, out []int64) {
	number := func(m map[string]any, k string) int64 {
		d, _ := m[k].(map[string]any)
		n, _ := d["packets"].(int64)
		return n
	}
	medias, _ := leg["medias"].([]any)
	for _, v := range medias {
		md, _ := v.(map[string]any)
		if str(md, "type") != "audio" {
			continue
		}
		var rtp map[string]any
		if streams, _ := md["streams"].([]any); len(streams) > 0 {
			rtp, _ = streams[0].(map[string]any)
		}
		in, out = append(in, number(rtp, "stats")), append(out, number(rtp, "stats_out"))
	}
	return in, out
}

// count asks the relay about a copy, and says why it carries nothing when that can be seen at once. The answer about a leg has the sides it listens to as well.
func (s *Subscriber) count(ctx context.Context, tag string, st *copyState) ([]streamCount, string, error) {
	legs := legTags(tag)
	var sent, got [][]int64 // of each side
	var copied []int64      // of all streams, in the order of the sides
	for i, leg := range legs {
		sides := st.from
		if len(legs) > 1 {
			sides = st.from[i : i+1]
		}
		m, side, err := s.side(ctx, st.callID, leg)
		if reasonIs(err, "unknown call-id") {
			return nil, "", ErrNoSession
		}
		if err != nil {
			return nil, "", fmt.Errorf("%w: query: %w", ErrMedia, err)
		}
		if side == nil {
			if s.gone(ctx, st.callID, st.from) {
				return nil, "", ErrNoSession
			}
			return nil, "the media relay has the copy no more", nil
		}
		_, out := audioPackets(side)
		copied = append(copied, out...)
		all, _ := m["tags"].(map[string]any)
		for _, name := range sides {
			party, _ := all[name].(map[string]any)
			if party == nil && s.gone(ctx, st.callID, st.from) {
				return nil, "", ErrNoSession
			}
			if party == nil {
				return nil, "the media relay has taken the copy off the call", nil
			}
			in, out := audioPackets(party)
			sent, got = append(sent, in), append(got, out)
		}
	}
	var counts []streamCount
	if len(sent) != 2 {
		return nil, "", nil
	}
	for i := range sent {
		for k, n := range sent[i] {
			c := streamCount{sent: n}
			if k < len(got[1-i]) {
				c.passed = got[1-i][k]
			}
			counts = append(counts, c)
		}
	}
	if len(copied) != len(counts) {
		return nil, "", nil // a stream was added to the call, or taken from it, since: which is which is not known
	}
	for i := range counts {
		counts[i].copied = copied[i]
	}
	return counts, "", nil
}

// copyOf is a recording that can say which copy of the relay it gets.
type copyOf interface{ copyTag() string }

func (r *udpRecording) copyTag() string    { return r.tag }
func (r *streamRecording) copyTag() string { return r.tag }

// broken is a call whose last recording was broken off.
type broken struct {
	req Request
	why string
}

// breakOff takes the recordings with these copies away (their sessions at the servers are ended by the caller: recs), and gives the calls that have none left.
func (s *Service) breakOff(tags map[string]string) (calls []broken, recs []Recording) {
	if len(tags) == 0 {
		return nil, nil
	}
	s.mu.Lock()
	for _, e := range s.recs {
		why := ""
		for _, rc := range slices.Clone(e.recs) {
			c, ok := rc.(copyOf)
			if !ok || tags[c.copyTag()] == "" || over(rc) {
				continue
			}
			why = tags[c.copyTag()]
			recs = append(recs, rc)
			s.without(e, rc)
		}
		if why != "" && len(e.recs) == 0 {
			calls = append(calls, broken{e.req, why})
		}
	}
	s.mu.Unlock()
	for _, c := range calls {
		if c.req.Emergency && s.Group.Alarm != nil {
			s.Group.Alarm(fmt.Sprintf("emergency call %s is no longer recorded: %s", c.req.CallID, c.why))
		} else if s.Logf != nil {
			s.Logf("the call %s is no longer recorded: %s", c.req.CallID, c.why)
		}
	}
	return calls, recs
}

// over says whether the server has ended the session itself: that is not undone.
func over(rc Recording) bool {
	if l, ok := rc.(lostSignaller); ok {
		select {
		case <-l.Lost():
			return true
		default:
		}
	}
	return false
}

// takeAll empties the table: the node gives its role up.
func (s *Service) takeAll() []Recording {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Recording
	for id, e := range s.recs {
		select {
		case <-e.ready:
			out = append(out, e.recs...)
			delete(s.recs, id)
			close(e.gone)
			s.stats.Ended++
		default: // it is being dialled: the next round takes it
		}
	}
	return out
}

// maxEnding is how many sessions at recording servers are ended at once when a node gives its role up or many copies are broken.
const maxEnding = 32

// endLater ends recordings beside the rounds: a server that does not answer holds each of them up for some seconds.
func (w *Watcher) endLater(recs []Recording) {
	queue := make(chan Recording, len(recs))
	for _, r := range recs {
		queue <- r
	}
	close(queue)
	for range min(len(recs), maxEnding) {
		w.running.Add(1)
		go func() {
			defer w.running.Done()
			for r := range queue {
				_ = r.End()
			}
		}()
	}
}

// CheckCopies looks for recordings that stand and get nothing (look: Subscriber.Broken). They count as not recorded, and the next round records their calls again.
func (w *Watcher) CheckCopies(ctx context.Context, look func(ctx context.Context) (map[string]string, error)) {
	if w.Standby != nil && w.Standby() {
		return
	}
	tags, err := look(ctx)
	if err != nil {
		w.say("copies", "siprec: whether the recordings get the audio of their calls could not be looked at: %v", err)
	}
	calls, recs := w.Svc.breakOff(tags)
	w.endLater(recs)
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range calls {
		w.again(c.req)
	}
}

// steadyFor is how long a recording must have stood for its end to be a new failure, and not one more of a series.
const steadyFor = 2 * maxWait

// again has a call recorded once more whose recording was broken off: at once, and after waits that grow when that recording is broken too. A call that is not an
// emergency call is left after MaxTries more recordings. The caller holds w.mu.
func (w *Watcher) again(r Request) {
	st, now := w.state[r.CallID], w.now()
	if st != nil && st.fromTag != r.FromTag {
		return // the Call-ID is used by a new call: the round records that one
	}
	if st == nil {
		// nothing in the configuration marks the call: its recording was asked for by hand
		st = &watched{fromTag: r.FromTag}
		if w.state == nil {
			w.state = map[string]*watched{}
		}
		if w.asked == nil {
			w.asked = map[string]Request{}
		}
		w.state[r.CallID], w.asked[r.CallID] = st, r
	}
	if now.Sub(st.recordedAt) >= steadyFor {
		st.broken = 0
	}
	st.broken++
	st.done, st.tries, st.noServer = false, 0, false
	st.missing, st.emergency, st.next = true, r.Emergency, now
	if st.broken > 1 {
		st.next = now.Add(growing(w.retryEvery(), st.broken-1, maxWait))
	}
	if st.broken > w.maxTries() && !r.Emergency {
		st.done = true
		if w.Logf != nil {
			w.Logf("siprec: the call %s is not recorded again: %d recordings of it lost its audio", r.CallID, st.broken)
		}
	}
}

// byHand are the calls to look at beside those of the list: their recordings were asked for by hand, and were broken off. One that has ended is forgotten.
func (w *Watcher) byHand(ctx context.Context, listed map[string]bool) []Pending {
	w.mu.Lock()
	var out []Pending
	var left []string
	for id, r := range w.asked {
		st := w.state[id]
		if listed[id] || st == nil || !st.missing && !st.busy && !w.Svc.has(id) {
			delete(w.asked, id)
			continue
		}
		if st.missing && st.done {
			left = append(left, id)
		}
		out = append(out, Pending{CallID: id, FromTag: r.FromTag})
	}
	w.mu.Unlock()
	for _, id := range left { // nobody else looks whether such a call still stands
		if _, err := w.Find(ctx, id); errors.Is(err, ErrNoCall) {
			w.mu.Lock()
			delete(w.asked, id)
			w.mu.Unlock()
			out = slices.DeleteFunc(out, func(p Pending) bool { return p.CallID == id })
		}
	}
	return out
}

func (w *Watcher) retryEvery() time.Duration { return cmp.Or(max(w.RetryEvery, 0), 10*time.Second) }
func (w *Watcher) maxTries() int             { return cmp.Or(max(w.MaxTries, 0), 6) }
