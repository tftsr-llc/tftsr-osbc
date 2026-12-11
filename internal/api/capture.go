// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"sort"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

const (
	captureDownHold = 5 * time.Minute  // a feed that went down keeps its alarm this long after the last time
	captureDropHold = 10 * time.Minute // a feed that drops copies keeps its alarm this long after the last time
)

// captureKinds are the counters the signalling service keeps for each capture feed (cap_<feed>_<kind>). A feed name has no underscore, so the kind is what follows
// the last one; a name of any other kind is not read.
var captureKinds = []string{"sent", "drop_queue", "drop_rate", "drop_size", "drop_down", "errors", "down"}

// captureDropReasons are the reasons of osbc_capture_dropped_total, with the counter that says each.
var captureDropReasons = []struct{ reason, kind string }{{"queue", "drop_queue"}, {"rate", "drop_rate"}, {"size", "drop_size"}, {"down", "drop_down"}}

// isCaptureCounter says whether a counter of the signalling service is one of a capture feed (those are metrics of their own, not events).
func isCaptureCounter(name string) bool { return strings.HasPrefix(name, "cap_") }

// captureCounters reads the capture counters into feed -> kind -> value. A name of a kind that is not in the list, or with no feed, is left out.
func captureCounters(counters map[string]int64) map[string]map[string]int64 {
	out := map[string]map[string]int64{}
	for name, v := range counters {
		rest, ok := strings.CutPrefix(name, "cap_")
		if !ok {
			continue
		}
		for _, k := range captureKinds {
			feed, ok := strings.CutSuffix(rest, "_"+k)
			if !ok || feed == "" || strings.Contains(feed, "_") {
				continue
			}
			if out[feed] == nil {
				out[feed] = map[string]int64{}
			}
			out[feed][k] = v
			break
		}
	}
	return out
}

func sortedFeeds(c map[string]map[string]int64) []string {
	feeds := make([]string, 0, len(c))
	for f := range c {
		feeds = append(feeds, f)
	}
	sort.Strings(feeds)
	return feeds
}

// captureMetrics adds the metrics of the capture feeds, only when the signalling service has counters for one. They restart from zero with the service.
func captureMetrics(p *prom, counters map[string]int64) {
	c := captureCounters(counters)
	if len(c) == 0 {
		return
	}
	feeds := sortedFeeds(c)
	p.family("osbc_capture_sent_total", "counter", "Messages copied to a capture feed, by feed; they restart from zero with the signalling service.")
	for _, f := range feeds {
		p.sample("osbc_capture_sent_total", c[f]["sent"], "feed", f)
	}
	p.family("osbc_capture_dropped_total", "counter", "Copies a capture feed did not get, by feed and reason (queue, rate, size, down); calls are not affected.")
	for _, f := range feeds {
		for _, r := range captureDropReasons {
			p.sample("osbc_capture_dropped_total", c[f][r.kind], "feed", f, "reason", r.reason)
		}
	}
	p.family("osbc_capture_errors_total", "counter", "Failed sends to a capture feed, by feed.")
	for _, f := range feeds {
		p.sample("osbc_capture_errors_total", c[f]["errors"], "feed", f)
	}
	p.family("osbc_capture_feed_down_events_total", "counter", "Times a capture feed over tcp or tls was found unreachable or too slow, by feed.")
	for _, f := range feeds {
		p.sample("osbc_capture_feed_down_events_total", c[f]["down"], "feed", f)
	}
}

// captureFeedTotals is, for each feed, the sum of its counters of the kinds: the name of a run is the feed, and a rise of the sum is a rise of one of them.
func captureFeedTotals(counters map[string]int64, kinds ...string) map[string]int64 {
	out := map[string]int64{}
	for feed, ks := range captureCounters(counters) {
		var sum int64
		for _, k := range kinds {
			sum += ks[k]
		}
		out[feed] = sum
	}
	return out
}

// noteCapture records the rises of the counters of the capture feeds. A feed seen for the first time after the first look counts from zero.
func (t *sigTracker) noteCapture(now time.Time, counters map[string]int64) {
	t.capDown.label, t.capDrop.label = "unreachable feeds", "dropping feeds"
	for _, x := range []struct {
		r     *run
		hold  time.Duration
		kinds []string
	}{{&t.capDown, captureDownHold, []string{"down"}}, {&t.capDrop, captureDropHold, []string{"drop_queue", "drop_rate", "drop_size", "errors"}}} {
		totals := captureFeedTotals(counters, x.kinds...)
		names := make([]string, 0, len(totals))
		for f := range totals {
			names = append(names, f)
			if x.r.prev != nil {
				if _, ok := x.r.prev[f]; !ok {
					x.r.prev[f] = 0
				}
			}
		}
		sort.Strings(names)
		x.r.note(now, names, totals, x.hold)
	}
}

// captureConds is the two alarms of the capture feeds.
func (t *sigTracker) captureConds(now time.Time) []alarm.Condition {
	t.capDown.label, t.capDrop.label = "unreachable feeds", "dropping feeds"
	return append(t.capDown.cond("capture.feed_unreachable", now, captureDownHold), t.capDrop.cond("capture.feed_dropping", now, captureDropHold)...)
}
