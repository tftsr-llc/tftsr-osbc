// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The watch over where media comes from (docs/NETWORK.md). The relay counts no packet as foreign when it takes media from anywhere, but it keeps a count for each
// RTP source (SSRC) of a stream: two that grow at the same time are two senders. A side that is held to one address (media_source learned, signalled) counts what
// it throws away as errors. And the address the relay sends to stands beside the one that was signalled. All of this is in the answer to `query`, which is asked for
// one call at a time: an answer about all calls in one string aborts this version of the relay when it is long.

// MediaStream is what the relay knows of the RTP one side of a call sends.
type MediaStream struct {
	Far       string           `json:"f,omitempty"` // where the relay sends
	Signalled string           `json:"s,omitempty"` // what the party's description says
	Fixed     bool             `json:"x,omitempty"` // the far address was learned from packets and is kept
	Strict    bool             `json:"t,omitempty"` // packets from elsewhere are thrown away, and are among Errors
	Errors    int64            `json:"e,omitempty"`
	Packets   int64            `json:"p,omitempty"`
	Sources   map[string]int64 `json:"r,omitempty"` // packets of each RTP source that sent any
}

// MediaCall is the RTP of a call, by side and stream.
type MediaCall struct {
	Emergency bool                   `json:"m,omitempty"`
	Streams   map[string]MediaStream `json:"s,omitempty"`
}

// MediaAsker is the part of the relay's control protocol the watch uses.
type MediaAsker interface {
	List(ctx context.Context) ([]string, error)
	MediaOf(ctx context.Context, callID string) (MediaCall, error)
}

// MediaOf asks about the media of one call.
func (c *Client) MediaOf(ctx context.Context, callID string) (MediaCall, error) {
	ans, err := c.Do(ctx, map[string]any{"command": "query", "call-id": callID})
	if err != nil {
		return MediaCall{}, err
	}
	return parseMedia(ans), nil
}

func endpointOf(v any) string {
	m, _ := v.(map[string]any)
	a, _ := m["address"].(string)
	p, _ := number(m["port"])
	if a == "" {
		return ""
	}
	return net.JoinHostPort(a, strconv.FormatInt(p, 10))
}

// parseMedia reads a query answer. What is not there or has another shape is left out: the watch then has nothing to say about it.
func parseMedia(ans map[string]any) MediaCall {
	c := MediaCall{Streams: map[string]MediaStream{}}
	tags, _ := ans["tags"].(map[string]any)
	for name, tv := range tags {
		tag, _ := tv.(map[string]any)
		if label, _ := tag["label"].(string); label == EmergencyLabel {
			c.Emergency = true
		}
		medias, _ := tag["medias"].([]any)
		for i, mv := range medias {
			media, _ := mv.(map[string]any)
			index, ok := number(media["index"])
			if !ok {
				index = int64(i) + 1
			}
			streams, _ := media["streams"].([]any)
			for _, sv := range streams {
				raw, _ := sv.(map[string]any)
				flags, _ := raw["flags"].([]any)
				has := func(f string) bool { return slices.Contains(flags, any(f)) }
				if !has("RTP") {
					continue
				}
				stats, _ := raw["stats"].(map[string]any)
				s := MediaStream{Far: endpointOf(raw["endpoint"]), Signalled: endpointOf(raw["advertised endpoint"]), Fixed: has("confirmed"), Strict: has("strict source address"), Sources: map[string]int64{}}
				s.Errors, _ = number(stats["errors"])
				s.Packets, _ = number(stats["packets"])
				ssrcs, _ := media["ingress SSRCs"].([]any)
				for _, rv := range ssrcs {
					r, _ := rv.(map[string]any)
					id, ok := number(r["SSRC"])
					if n, _ := number(r["packets"]); ok && n > 0 {
						s.Sources[strconv.FormatInt(id, 10)] = n
					}
				}
				c.Streams[name+"/"+strconv.FormatInt(index, 10)] = s
				break // the first is the audio; with RTCP on the same port there is no other
			}
		}
	}
	return c
}

// MediaEvent is a call in which something was seen.
type MediaEvent struct {
	ID        string    `json:"id"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Emergency bool      `json:"emergency,omitempty"`
}

// MediaEvents are the calls in which one kind of thing was seen.
type MediaEvents struct {
	Total int64        `json:"total"` // calls since the host started, each once while it is remembered
	Calls []MediaEvent `json:"calls,omitempty"`
}

// MediaState is what the watch keeps from one run to the next.
type MediaState struct {
	Time       time.Time            `json:"time"`
	Incomplete bool                 `json:"incomplete,omitempty"` // time ran out before every call was asked about
	Seen       map[string]MediaCall `json:"seen,omitempty"`
	Unexpected MediaEvents          `json:"unexpected"`
	Changed    MediaEvents          `json:"changed"`
}

const (
	// MediaHold is how long a call is told after the last time something was seen in it.
	MediaHold = 10 * time.Minute
	// mediaPause is the time between the two looks at a call that is in doubt.
	mediaPause = 2 * time.Second
	// a sender counts when this many packets of it came during the pause (it is 100 at 20 ms), and a refusal when this many came since the last run
	mediaPackets, mediaRefused = 5, 25
	// maxMediaDoubts bounds the second look, maxMediaCalls the calls that are remembered.
	maxMediaDoubts, maxMediaCalls = 200, 1000
	// mediaGap is the age from which the state of the last run is no measure for errors any more.
	mediaGap = 5 * time.Minute
)

// WatchMedia asks about every call and compares with the last run. A call in doubt is looked at a second time after a pause: what is told is what goes on in calls
// whose media flows here at this moment. pause waits (nil: a timer).
func WatchMedia(ctx context.Context, r MediaAsker, prev MediaState, now func() time.Time, pause func(context.Context, time.Duration)) (MediaState, error) {
	if pause == nil {
		pause = func(ctx context.Context, d time.Duration) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}
	}
	ids, err := r.List(ctx)
	if err != nil {
		return prev, err
	}
	at := now()
	st := MediaState{Time: at, Seen: make(map[string]MediaCall, len(ids)), Unexpected: prev.Unexpected.after(at), Changed: prev.Changed.after(at)}
	recent := !prev.Time.IsZero() && at.Sub(prev.Time) <= mediaGap
	var doubts []string
	for _, id := range ids {
		old, had := prev.Seen[id]
		if ctx.Err() != nil {
			st.Incomplete = true
			if had {
				st.Seen[id] = old
			}
			continue
		}
		c, err := r.MediaOf(ctx, id)
		if err != nil {
			continue // the call has ended since the list was made
		}
		st.Seen[id] = c
		if len(doubts) < maxMediaDoubts && c.doubtful(old, had, recent) {
			doubts = append(doubts, id)
		}
	}
	if len(doubts) == 0 {
		return st, nil
	}
	pause(ctx, mediaPause)
	for _, id := range doubts {
		if ctx.Err() != nil {
			st.Incomplete = true
			break
		}
		c, err := r.MediaOf(ctx, id)
		if err != nil {
			continue
		}
		unexpected, changed := c.judge(st.Seen[id], prev.Seen[id], recent)
		if unexpected {
			st.Unexpected.add(id, at, c.Emergency)
		}
		if changed {
			st.Changed.add(id, at, c.Emergency)
		}
	}
	return st, nil
}

// refused says whether a side that is held to one address threw away more than a stray packet since the last run.
func (s MediaStream) refused(old MediaStream) bool {
	return s.Strict && s.Errors-old.Errors >= mediaRefused
}

// moved says whether the relay sends elsewhere than at the last run although nothing was signalled.
func (s MediaStream) moved(old MediaStream) bool {
	return old.Fixed && old.Far != "" && s.Far != "" && s.Far != old.Far && s.Signalled == old.Signalled
}

func (c MediaCall) doubtful(old MediaCall, had, recent bool) bool {
	for k, s := range c.Streams {
		o := old.Streams[k]
		if len(s.Sources) > 1 || (recent && s.refused(o)) || (had && s.moved(o)) {
			return true
		}
	}
	return false
}

// judge compares the second look with the first, and the first with the last run.
func (c MediaCall) judge(first, old MediaCall, recent bool) (unexpected, changed bool) {
	for k, s := range c.Streams {
		f := first.Streams[k]
		senders := 0
		for id, n := range s.Sources {
			if n-f.Sources[id] >= mediaPackets {
				senders++
			}
		}
		if senders > 1 || (recent && f.refused(old.Streams[k]) && s.Errors-f.Errors >= mediaPackets) {
			unexpected = true
		}
		if f.moved(old.Streams[k]) && s.Packets > f.Packets {
			changed = true
		}
	}
	return unexpected, changed
}

// after is e without the calls whose time is over.
func (e MediaEvents) after(now time.Time) MediaEvents {
	out := MediaEvents{Total: e.Total}
	for _, c := range e.Calls {
		if age := now.Sub(c.Last); age < MediaHold && age > -time.Minute {
			out.Calls = append(out.Calls, c)
		}
	}
	return out
}

func (e *MediaEvents) add(id string, at time.Time, emergency bool) {
	for i := range e.Calls {
		if e.Calls[i].ID == id {
			e.Calls[i].Last = at
			return
		}
	}
	e.Total++
	if len(e.Calls) < maxMediaCalls {
		e.Calls = append(e.Calls, MediaEvent{ID: id, First: at, Last: at, Emergency: emergency})
	}
}

// MediaReport is what is published of one kind.
type MediaReport struct {
	Total int64     `json:"total"`
	Now   int       `json:"now"` // calls in the last MediaHold
	Since time.Time `json:"since,omitzero"`
	Names []string  `json:"names,omitempty"` // up to three of them, emergency calls first
}

// Report is the events in a few words. A Call-ID was written by the other side: it is cut to length and to plain characters.
func (e MediaEvents) Report() MediaReport {
	r := MediaReport{Total: e.Total, Now: len(e.Calls)}
	calls := slices.Clone(e.Calls)
	slices.SortStableFunc(calls, func(a, b MediaEvent) int {
		if a.Emergency != b.Emergency {
			if a.Emergency {
				return -1
			}
			return 1
		}
		return a.First.Compare(b.First)
	})
	for i, c := range calls {
		if r.Since.IsZero() || c.First.Before(r.Since) {
			r.Since = c.First
		}
		if i >= 3 {
			continue
		}
		n := strings.Map(func(x rune) rune {
			if x < 0x21 || x > 0x7e {
				return -1
			}
			return x
		}, c.ID)
		if len(n) > 64 {
			n = n[:64] + "..."
		}
		if c.Emergency {
			n += " (emergency)"
		}
		r.Names = append(r.Names, n)
	}
	return r
}
