// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// The alarms of the signalling service and the media relay, from the status osbc-sigstatus publishes.
const (
	restartWindow   = 10 * time.Minute // restarts counted
	restartLimit    = 3                // this many in the window is a restart loop
	relayCrashHold  = time.Hour        // a crash of the media relay keeps its alarm this long
	refusalHold     = 5 * time.Minute  // a refused call keeps its alarm this long
	emergencyHold   = 10 * time.Minute // an emergency refusal keeps its alarm this long
	tlsMissingFor   = time.Minute      // a TLS trunk with no verified address this long is an alarm (the first probe takes a few seconds)
	dnsNoneFor      = time.Minute      // a trunk whose host name has no address this long is an alarm (the first lookups take some seconds)
	dnsLastKnownFor = 5 * time.Minute  // and one whose last known address is in use this long
	dnsEndingWithin = 6 * time.Hour    // the end of the trust in the last known addresses is told this long before
	dnsRunWithin    = 5 * time.Minute  // the resolver runs every 30 s, and a run ends within three minutes
	dnsStallFor     = 2 * time.Minute  // the clock of the host may have jumped: it must be so for this long

	lostRoutingHold  = 10 * time.Minute // calls routed to the default trunk keep their alarm this long after the last
	lostUnmappedHold = 30 * time.Minute // a mapping that names no configured trunk keeps its alarm this long after the last
	textDeclinedHold = 10 * time.Minute // calls carried without their text keep the alarm this long after the last
	lostPolls        = 3                // polls (looks at the status) that raise, or clear, the alarm of a sidecar that does not answer
)

// signallingIDs are the alarms decided from the published status. They are managed only while that status is current: when it is not, what
// they say is not known, and an alarm that was raised stays until a current status says it is over.
var signallingIDs = []string{"signalling.down", "signalling.restarting", "media.relay.down", "media.relay.crashed", "emergency.refused", "invite.refused", "invite.ratelimited", "signalling.counters.unknown", "signalling.status.unknown", "signalling.memory.high", "signalling.memory.critical", "media.ports.high", "media.ports.critical", "media.reaper.stalled", "signalling.calls.lost", "signalling.calls.silent", "signalling.calls.uncopied", "media.sessions.stuck", "media.sessions.unproven", "tls.cert.expiring", "tls.cert.expired", "tls.cert.notyet", "tls.cert.unreadable", "tls.cert.pair", "lost.unreachable", "lost.default_routing", "lost.unmapped_uri", "capture.feed_unreachable", "capture.feed_dropping", "msrp.text.declined", "calls.long", "calls.ringing.long", "calls.emergency.overlimit", "media.source.unexpected", "media.source.changed", "media.source.changed.emergency"}

// The use of the relay's ports from which the alarms are raised.
const (
	portsHigh     = 70
	portsCritical = 90
	shmemHigh     = 80
	shmemCritical = 90
	shmemGap      = 5
	portsGap      = 5 // an alarm ends this far below its threshold

	certStartGrace = 2 * time.Minute     // a certificate that starts this far ahead or less is valid: the issuer's clock and this one differ a little
	certWarnBefore = 30 * 24 * time.Hour // a certificate that ends within this is an alarm
	stuckHold      = 3 * time.Minute     // the state of the reaper is seen between two of its runs, which are a minute apart
	callsLostHold  = keepcalls.LossHold  // calls a restart lost keep their alarm this long after it
	uncopiedAfter  = 5 * time.Minute     // no copy of the calls for this long is an alarm
	// changingAfter is how long the signalling service may be stopping (keepcalls.LongestWait) or starting before that is taken for a fault.
	changingAfter       = 3 * time.Minute
	dialogsStalledAfter = 5 * time.Minute // no listing of the dialogs for this long is an alarm
)

// emergencyCounters are the counters of emergency calls the signalling service refused.
var emergencyCounters = []string{"cac_refused_emergency", "license_refused_emergency", "emergency_refused_cap", "emergency_refused_source", "emergency_guarantee_refused", "tls_gate_refused_emergency", "dns_refused_emergency", "lost_overflow_unavailable_emergency", "route_failover_unavailable_emergency", "replay_too_large_emergency", "sdp_too_large_emergency"}

// refusalCounters are the counters of calls (not emergency calls) the signalling service refused with a 503: over a trunk's call limit or rate of calls, over its
// source's rate or the global rate.
var refusalCounters = []string{"cac_refused", "cps_refused", "license_refused"}

// rateCounters are the refusals over the rate of INVITEs of a source or of all sources together: a flood, which a spoofed source address can cause without being a
// trusted peer, so it is an alarm of its own (and a lesser one).
var rateCounters = []string{"rate_refused_source", "rate_refused_global"}

// lostRoutingCounters are what says calls went to default_trunk because LoST could not answer: the outcomes of the sidecar that are failures to answer, and the
// counters of the signalling service for a sidecar that did not answer or a request that found every worker busy. What the caller or the policy causes (no
// location, a location that cannot be read, a location by reference, routing refused, a service that is not an emergency one) is a metric only, and a mapping
// that names no configured trunk is the alarm lost.unmapped_uri.
var (
	lostRoutingOutcomes  = []string{"timeout", "unreachable", "server-error", "redirect", "bad-response", "rejected", "overload"}
	lostRoutingKamailio  = []string{"lost_default_noanswer", "lost_default_noworker"}
	lostUnmappedOutcomes = []string{"unmapped-uri"}
	lostIDs              = []string{"lost.unreachable", "lost.default_routing", "lost.unmapped_uri"}
)

// overCounters count the emergency calls let in over a trunk's limit of calls or the license's number of calls.
var overCounters = []string{"cac_exceeded_emergency", "license_exceeded_emergency"}

// longDetail names the long calls, as many as fit (their Call-IDs: what `calls end` takes).
func longDetail(ids []string) string {
	d := fmt.Sprintf("%d calls older than max_call_seconds, not ended:", len(ids))
	for _, id := range ids {
		if len(d)+len(id)+1 > 500 {
			return d + " ..."
		}
		d += " " + id
	}
	return d
}

// ringingDetail says how many calls have rung for long, and from where (the addresses `calls end` takes).
func ringingDetail(r []sigstatus.Ringing) string {
	total, parts := 0, []string{}
	for _, s := range r {
		total += s.Calls
		parts = append(parts, fmt.Sprintf("%d from %s", s.Calls, s.Source))
	}
	d := fmt.Sprintf("%d calls have rung for more than %d minutes (see calls list): %s", total, int(sigstatus.RingingLongAge.Minutes()), strings.Join(parts, ", "))
	return d[:min(len(d), 500)]
}

// textCounters are the calls carried with their audio and without the text they offered.
var textCounters = []string{"text_declined"}

// run follows a set of counters of refusals: the alarm is held for a while after the last rise, and its detail is steady while the refusals go on (a detail that
// changes is written to disk each time, and a flood could cause that for as long as it lasts).
type run struct {
	label string // what the detail says before the names: "refusals" when empty
	prev  map[string]int64
	at    time.Time // the last rise
	since time.Time // the start of the run the alarm is in
	names map[string]bool
}

// note records the rises of the counters.
func (r *run) note(now time.Time, names []string, counters map[string]int64, hold time.Duration) {
	cur, rose := risenNames(names, r.prev, counters)
	if r.prev == nil {
		r.prev = map[string]int64{}
	}
	for k, v := range cur { // the values of other names (another source of the same run) are kept
		r.prev[k] = v
	}
	if len(rose) == 0 {
		return
	}
	if r.at.IsZero() || now.Sub(r.at) >= hold { // a new run
		r.since, r.names = now, map[string]bool{}
	}
	r.at = now
	for _, n := range rose {
		r.names[n] = true
	}
}

// cond is the alarm while the run is held.
func (r *run) cond(id string, now time.Time, hold time.Duration) []alarm.Condition {
	if r.at.IsZero() || now.Sub(r.at) >= hold {
		return nil
	}
	var names []string
	for n := range r.names {
		names = append(names, n)
	}
	sort.Strings(names)
	d := strings.Join(names, ", ")
	if d != "" {
		d += " "
	}
	label := r.label
	if label == "" {
		label = "refusals"
	}
	return []alarm.Condition{{ID: id, Detail: label + ": " + d + "since " + r.since.UTC().Format("15:04:05Z")}}
}

// stampRe is the time that the detail of the emergency alarm ends with.
var stampRe = regexp.MustCompile(`( \(\d\d:\d\d:\d\dZ\))+$`)

// sigTracker remembers what the alarms need beyond one status: restarts over time, the emergency counters, how long a TLS trunk has had no
// verified address.
type sigTracker struct {
	mu          sync.Mutex
	restarts    int
	haveRest    bool
	restartAt   []time.Time
	relayRest   int       // the restarts of the media relay at the last look
	haveRelay   bool      // there was a look
	crashes     int       // the crashes of the media relay the alarm speaks of
	crashSince  time.Time // the first of them
	crashAt     time.Time // the last
	emerg       map[string]int64
	emergAt     time.Time
	emergDetail string
	refus       run
	rate        run
	capDown     run       // capture feeds that went down
	capDrop     run       // capture feeds that drop copies
	changingAt  time.Time // the last look at which the service was not between running and not running
	copiedAt    time.Time // the last look that found a copy of the calls (or no service to copy them from)
	textDecl    run       // calls carried without their text
	over        run       // emergency calls let in over a trunk's limit of calls
	lostRoute   run       // calls that went to the default trunk because LoST could not answer
	lostUnmap   run       // mappings that name no configured trunk
	lostBad     int       // consecutive polls on which the sidecar was unreachable
	lostGood    int       // consecutive polls on which it was not (while the alarm is raised)
	lostRaised  bool      // lost.unreachable
	lostSeen    bool      // the status had a LoST block (or an alarm of LoST was kept): its alarms are managed
	lostWhy     string    // the detail of lost.unreachable
	missingFrom map[string]time.Time
	dnsFrom     map[string]time.Time // since when the host name of a trunk does not resolve
	dnsStall    time.Time            // since when the resolver has not finished a run
	shmemLevel  int                  // 0: no alarm, 1: high, 2: critical (and high)
	portsLevel  int                  // 0: no alarm, 1: high, 2: critical (and high)
	listedAt    time.Time            // when the dialogs were last listed, or when this was first asked (the first listing is awaited from then)
	stuckAt     time.Time            // when the reaper last said that released sessions are still in the relay
	seeded      bool
}

// seed gives the tracker what it cannot know after the service restarted: the alarms the engine kept. An emergency refusal is held for another
// full hold, a TLS trunk that was alarmed stays alarmed until a verified address shows, and a restart loop stays until the window has passed.
func (t *sigTracker) seed(now time.Time, active []alarm.Alarm) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seeded {
		return
	}
	t.seeded = true
	t.lostRoute.label, t.lostUnmap.label = "default routing", "LoST mapping"
	for _, a := range active {
		switch a.ID {
		case "lost.default_routing":
			t.lostSeen = true
			t.lostRoute.at, t.lostRoute.since, t.lostRoute.names = now, now, namesOf(a.Detail)
		case "lost.unmapped_uri":
			t.lostSeen = true
			t.lostUnmap.at, t.lostUnmap.since, t.lostUnmap.names = now, now, namesOf(a.Detail)
		case "lost.unreachable":
			t.lostSeen, t.lostRaised, t.lostWhy = true, true, a.Detail
			t.lostBad, t.lostGood = lostPolls, 0
		case "calls.emergency.overlimit":
			t.over.at, t.over.since, t.over.names = now, now, namesOf(a.Detail)
		case "msrp.text.declined":
			t.textDecl.at, t.textDecl.since, t.textDecl.names = now, now, namesOf(a.Detail)
		case "capture.feed_unreachable":
			t.capDown.at, t.capDown.since, t.capDown.names = now, now, namesOf(a.Detail)
		case "capture.feed_dropping":
			t.capDrop.at, t.capDrop.since, t.capDrop.names = now, now, namesOf(a.Detail)
		case "emergency.refused":
			t.emergAt, t.emergDetail = now, stampRe.ReplaceAllString(a.Detail, "")
		case "invite.refused": // held for another full hold, with what it said
			t.refus.at, t.refus.since, t.refus.names = now, now, namesOf(a.Detail)
		case "invite.ratelimited":
			t.rate.at, t.rate.since, t.rate.names = now, now, namesOf(a.Detail)
		case "trunk.tls":
			if t.missingFrom == nil {
				t.missingFrom = map[string]time.Time{}
			}
			t.missingFrom[a.Key] = now.Add(-tlsMissingFor)
		case "trunk.dns", "source.dns", "dns.trust_ending", "dns.trust_ended": // whichever it was, it stood long enough
			if t.dnsFrom == nil {
				t.dnsFrom = map[string]time.Time{}
			}
			t.dnsFrom[a.Key] = now.Add(-dnsLastKnownFor)
		case "dns.stalled":
			t.dnsStall = now.Add(-dnsStallFor)
		case "signalling.restarting":
			for i := 0; i < restartLimit; i++ {
				t.restartAt = append(t.restartAt, now)
			}
		case "media.relay.crashed":
			t.crashAt, t.crashSince, t.crashes = now, now, 1
			if m := crashRe.FindStringSubmatch(a.Detail); m != nil {
				t.crashes, _ = strconv.Atoi(m[1])
				if at, err := time.Parse("15:04:05Z", m[2]); err == nil {
					t.crashSince = at
				}
			}
		case "signalling.memory.high":
			t.shmemLevel = max(t.shmemLevel, 1)
		case "signalling.memory.critical":
			t.shmemLevel = 2
		case "media.ports.high":
			t.portsLevel = max(t.portsLevel, 1)
		case "media.ports.critical":
			t.portsLevel = 2
		}
	}
}

// crashRe reads the detail of media.relay.crashed back.
var crashRe = regexp.MustCompile(`^ended unexpectedly (\d+) times? since (\d\d:\d\d:\d\dZ)`)

// relayCrashed is the alarm of a media relay that ended by itself. systemd starts it again within seconds, so its state says nothing: the count of the restarts
// systemd made is what shows it. The first look is the baseline, and a count that fell is a restart by hand.
func (t *sigTracker) relayCrashed(now time.Time, relay sigstatus.Service) []alarm.Condition {
	if relay.Present {
		if t.haveRelay && relay.Restarts > t.relayRest {
			if t.crashes == 0 || now.Sub(t.crashAt) >= relayCrashHold {
				t.crashes, t.crashSince = 0, now
			}
			t.crashes += relay.Restarts - t.relayRest
			t.crashAt = now
		}
		t.relayRest, t.haveRelay = relay.Restarts, true
	}
	if t.crashes == 0 || now.Sub(t.crashAt) >= relayCrashHold {
		return nil
	}
	times := "times"
	if t.crashes == 1 {
		times = "time"
	}
	return []alarm.Condition{{ID: "media.relay.crashed", Detail: fmt.Sprintf("ended unexpectedly %d %s since %s: the calls of that moment lost their audio", t.crashes, times, t.crashSince.UTC().Format("15:04:05Z"))}}
}

// conditions are the alarms that are true for the status, and the ids that status can speak for: with no current status only the alarm
// about that is managed, so the alarms that were raised stay as they were. A table that could not be read speaks for nothing: its alarms
// stay too, and an alarm says it cannot be read.
func (t *sigTracker) conditions(now time.Time, st sigstatus.Status, err error, tlsTrunks []string) (conds []alarm.Condition, managed []string) {
	if err != nil {
		detail := "no current status is published (" + errClass(err) + ")"
		return []alarm.Condition{{ID: "signalling.status.unknown", Detail: detail}}, []string{"signalling.status.unknown"}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	managed = []string{"signalling.down", "signalling.restarting", "media.relay.down", "media.relay.crashed", "signalling.status.unknown", "signalling.counters.unknown", "calls.emergency.overlimit", "emergency.refused", "invite.refused", "invite.ratelimited", "capture.feed_unreachable", "capture.feed_dropping", "msrp.text.declined"}
	// a planned restart waits for the calls that are being set up, and is no fault: it is one when it does not come to an end
	if !st.Kamailio.Changing || t.changingAt.IsZero() {
		t.changingAt = now
	}
	switch long := now.Sub(t.changingAt); {
	case st.Kamailio.Changing && long >= changingAfter:
		conds = append(conds, alarm.Condition{ID: "signalling.down", Detail: fmt.Sprintf("state %s for %s", st.Kamailio.State, long.Round(time.Minute))})
	case !st.Kamailio.Serves():
		conds = append(conds, alarm.Condition{ID: "signalling.down", Detail: "state " + st.Kamailio.State})
	}
	// a restart loop: the count of restarts systemd made rose, several times in a few minutes
	if t.haveRest && st.Kamailio.Restarts > t.restarts {
		for i := 0; i < st.Kamailio.Restarts-t.restarts && i < restartLimit; i++ {
			t.restartAt = append(t.restartAt, now)
		}
	}
	t.restarts, t.haveRest = st.Kamailio.Restarts, true
	keep := t.restartAt[:0]
	for _, at := range t.restartAt {
		if now.Sub(at) < restartWindow {
			keep = append(keep, at)
		}
	}
	t.restartAt = keep
	if len(t.restartAt) >= restartLimit {
		conds = append(conds, alarm.Condition{ID: "signalling.restarting", Detail: fmt.Sprintf("%d restarts in %s", len(t.restartAt), restartWindow)})
	}
	if st.Relay.Present && !st.Relay.Active {
		conds = append(conds, alarm.Condition{ID: "media.relay.down", Detail: "state " + st.Relay.State})
	}
	conds = append(conds, t.relayCrashed(now, st.Relay)...)
	if !st.Kamailio.Serves() { // a service that is not running holds no memory: its alarms end (its being down is the alarm)
		managed = append(managed, "signalling.memory.high", "signalling.memory.critical")
		t.shmemLevel = 0
	}
	if !st.Relay.Present { // a host with no relay has no ports to watch: the alarms end
		managed = append(managed, "media.ports.high", "media.ports.critical", "media.reaper.stalled", "media.sessions.stuck", "media.sessions.unproven")
		t.stuckAt = time.Time{}
		t.portsLevel = 0
	}
	if st.Relay.Present {
		managed = append(managed, "media.sessions.stuck", "media.sessions.unproven")
		if st.ReaperKept {
			conds = append(conds, alarm.Condition{ID: "media.sessions.unproven", Detail: "the media relay has quiet sessions without a dialog whose calls nothing proves to be ended: they stay (media sessions lists them)"})
		}
		if st.ReaperStuck {
			t.stuckAt = now
		}
		if !t.stuckAt.IsZero() && now.Sub(t.stuckAt) < stuckHold {
			conds = append(conds, alarm.Condition{ID: "media.sessions.stuck", Detail: "the media relay said that it released sessions, and still has them with their ports"})
		}
	}
	// The listing of the dialogs is what keeps the reaper from releasing the sessions of live calls: when it stops, nothing is reaped and the ports
	// fill. It is looked for only while there is a relay and the signalling service runs (which lists nothing when it does not).
	if st.Relay.Present && st.Kamailio.Serves() {
		managed = append(managed, "media.reaper.stalled")
		if t.listedAt.IsZero() {
			t.listedAt = now
		}
		if st.Dialogs != nil && st.Dialogs.Time.After(t.listedAt) {
			t.listedAt = st.Dialogs.Time
		}
		if now.Sub(t.listedAt) >= dialogsStalledAfter {
			conds = append(conds, alarm.Condition{ID: "media.reaper.stalled", Detail: fmt.Sprintf("the dialogs have not been listed for %s, so no relay session without a dialog is released", now.Sub(t.listedAt).Round(time.Minute))})
		}
	} else {
		t.listedAt = time.Time{}
	}
	managed = append(managed, "signalling.calls.lost", "signalling.calls.silent", "signalling.calls.uncopied")
	if r := st.Restored; r != nil && r.Problem != "" && now.Sub(r.Time) < callsLostHold {
		conds = append(conds, alarm.Condition{ID: "signalling.calls.lost", Detail: fmt.Sprintf("%s were left out and %d were kept at the start of %s: %s", keepcalls.Lost(r.LeftOut, r.Unknown), r.Calls, r.Time.UTC().Format("15:04:05Z"), r.Problem)})
	} else if r != nil && r.Earlier != nil && now.Sub(r.Earlier.Time) < callsLostHold {
		e := r.Earlier
		conds = append(conds, alarm.Condition{ID: "signalling.calls.lost", Detail: fmt.Sprintf("%s were left out at a start of %s: %s", keepcalls.Lost(e.LeftOut, e.Unknown), e.Time.UTC().Format("15:04:05Z"), e.Problem)})
	}
	if r := st.Restored; r != nil && r.Silent > 0 && now.Sub(r.Time) < callsLostHold {
		conds = append(conds, alarm.Condition{ID: "signalling.calls.silent", Detail: fmt.Sprintf("%d of the calls kept at the start of %s go on without audio: nothing ends them", r.Silent, r.Time.UTC().Format("15:04:05Z"))})
	}
	if st.Calls != nil || !st.Kamailio.Active || t.copiedAt.IsZero() {
		t.copiedAt = now
	}
	if now.Sub(t.copiedAt) >= uncopiedAfter {
		conds = append(conds, alarm.Condition{ID: "signalling.calls.uncopied", Detail: "osbc-keepcalls.service has made no copy for some minutes"})
	}
	if st.CertsKnown { // the certificates the TLS configuration names: what ends soon, what has ended, what cannot be read
		managed = append(managed, "tls.cert.expiring", "tls.cert.expired", "tls.cert.notyet", "tls.cert.unreadable", "tls.cert.pair")
		// A CA bundle is judged as a whole, by the roots that are valid now: one alarm for the file, when nothing in it is valid for longer than the warning (a bundle a
		// carrier supplies holds expired roots the operator cannot renew, and roots that start later), or when none is valid yet. A certificate of the SBC's own (and its
		// chain) is one alarm for each.
		bundleEnd, bundleFrom := map[string]time.Time{}, map[string]time.Time{} // the latest end of a root valid now; the earliest start of the others
		for _, c := range st.Certs {
			if c.Role != "ca" || c.Error != "" || c.Fingerprint == "" || c.NotAfter.IsZero() {
				continue
			}
			if c.NotBefore.IsZero() || !now.Before(c.NotBefore) {
				if c.NotAfter.After(bundleEnd[c.File]) {
					bundleEnd[c.File] = c.NotAfter
				}
			} else if f, ok := bundleFrom[c.File]; !ok || c.NotBefore.Before(f) {
				bundleFrom[c.File] = c.NotBefore
			}
		}
		done := map[string]bool{}
		for _, c := range st.Certs {
			fk := certKey(c.File)
			name := c.Subject
			if name == "" {
				name = c.Fingerprint
			}
			end, start, what := c.NotAfter, c.NotBefore, fmt.Sprintf("certificate %q", name)
			key := fk + ":" + c.Fingerprint
			if c.Role == "ca" && c.Error == "" && c.Fingerprint != "" && !c.NotAfter.IsZero() {
				if done[c.File] {
					continue
				}
				done[c.File], what, key = true, "CA file (the last of its certificates)", fk
				if bundleEnd[c.File].IsZero() { // none is valid now: it is not yet, or it has ended
					if f, ok := bundleFrom[c.File]; ok {
						conds = append(conds, alarm.Condition{ID: "tls.cert.notyet", Key: key, Detail: fmt.Sprintf("CA file %s: no certificate in it is valid yet (the first from %s)", c.File, f.UTC().Format("2006-01-02 15:04Z"))})
						continue
					}
				}
				end, start = bundleEnd[c.File], time.Time{}
				if end.IsZero() { // all have ended: the latest end of any of them
					for _, x := range st.Certs {
						if x.File == c.File && x.Role == "ca" && x.Error == "" && x.NotAfter.After(end) {
							end = x.NotAfter
						}
					}
				}
			}
			left := end.Sub(now)
			switch {
			case c.Error == sigstatus.PairMismatch, c.Error == sigstatus.PairNoKey, c.Error == sigstatus.PairNoBlock:
				conds = append(conds, alarm.Condition{ID: "tls.cert.pair", Key: fk, Detail: fmt.Sprintf("%s: %s", c.File, c.Error)})
			case c.Error != "":
				conds = append(conds, alarm.Condition{ID: "tls.cert.unreadable", Key: fk, Detail: fmt.Sprintf("%s: %s", c.File, c.Error)})
			case end.IsZero() || c.Fingerprint == "":
				conds = append(conds, alarm.Condition{ID: "tls.cert.unreadable", Key: fk, Detail: c.File + ": no end date in the status"})
			case left <= 0:
				conds = append(conds, alarm.Condition{ID: "tls.cert.expired", Key: key, Detail: fmt.Sprintf("%s in %s ended %s", what, c.File, end.UTC().Format("2006-01-02"))})
			case c.Role == "certificate" && start.Sub(now) > certStartGrace:
				// not valid by this host's clock yet: the certificate that it replaces no longer ends in any alarm (the new file is the one that is read), so the renewal
				// looks done. A start a minute or two ahead is a clock that differs a little, and is nothing
				conds = append(conds, alarm.Condition{ID: "tls.cert.notyet", Key: key, Detail: fmt.Sprintf("%s in %s is valid from %s", what, c.File, start.UTC().Format("2006-01-02 15:04Z"))})
			case left <= certWarnBefore:
				conds = append(conds, alarm.Condition{ID: "tls.cert.expiring", Key: key, Detail: fmt.Sprintf("%s in %s ends %s (%d days)", what, c.File, end.UTC().Format("2006-01-02"), int(left.Hours()/24))})
			}
		}
	}
	if st.Shmem != nil && st.Kamailio.Serves() { // unknown memory is neither an alarm nor an end of one
		managed = append(managed, "signalling.memory.high", "signalling.memory.critical")
		p := st.Shmem.Percent
		switch {
		case p >= shmemCritical || (t.shmemLevel == 2 && p >= shmemCritical-shmemGap):
			t.shmemLevel = 2
		case p >= shmemHigh || (t.shmemLevel >= 1 && p >= shmemHigh-shmemGap):
			t.shmemLevel = 1
		default:
			t.shmemLevel = 0
		}
		detail := fmt.Sprintf("%d%% of the signalling service's shared memory (%d MiB) is in use", p, st.Shmem.Total>>20) // not the bytes in use: a detail that changes is written to disk each time
		if t.shmemLevel >= 1 {
			conds = append(conds, alarm.Condition{ID: "signalling.memory.high", Detail: detail})
		}
		if t.shmemLevel == 2 {
			conds = append(conds, alarm.Condition{ID: "signalling.memory.critical", Detail: detail})
		}
	}
	if st.Ports != nil { // unknown ports are neither an alarm nor an end of one
		managed = append(managed, "media.ports.high", "media.ports.critical")
		// raised at 70% and 90%, ended below 65% and 85%: a use that hovers at a threshold must not raise and clear an alarm every half minute
		p := st.Ports.Percent
		switch {
		case p >= portsCritical || (t.portsLevel == 2 && p >= portsCritical-portsGap):
			t.portsLevel = 2
		case p >= portsHigh || (t.portsLevel >= 1 && p >= portsHigh-portsGap):
			t.portsLevel = 1
		default:
			t.portsLevel = 0
		}
		detail := fmt.Sprintf("%d of %d ports in use (%d%%)", st.Ports.Used, st.Ports.Total, p)
		if t.portsLevel >= 1 { // the worse alarm adds to the first: the end of the first is not news when things got worse
			conds = append(conds, alarm.Condition{ID: "media.ports.high", Detail: detail})
		}
		if t.portsLevel == 2 {
			conds = append(conds, alarm.Condition{ID: "media.ports.critical", Detail: detail})
		}
	}
	if m := st.Media; m != nil { // the watch holds each call for a while itself, and a report that is not there is neither an alarm nor an end of one
		managed = append(managed, "media.source.unexpected", "media.source.changed", "media.source.changed.emergency")
		conds = append(conds, mediaCond("media.source.unexpected", m.Unexpected)...)
		conds = append(conds, mediaCond("media.source.changed", m.Changed)...)
		conds = append(conds, mediaCond("media.source.changed.emergency", m.ChangedEmergency)...)
	}
	if st.Kamailio.Active && !st.CountersOK {
		conds = append(conds, alarm.Condition{ID: "signalling.counters.unknown", Detail: "the control socket gave no counters"})
	}
	if st.CountersOK {
		t.noteEmergency(now, st)
		t.noteRefusals(now, st)
		t.noteCapture(now, st.Counters)
		t.textDecl.note(now, textCounters, st.Counters, textDeclinedHold)
		t.over.note(now, overCounters, st.Counters, emergencyHold)
	}
	if !t.emergAt.IsZero() && now.Sub(t.emergAt) < emergencyHold {
		conds = append(conds, alarm.Condition{ID: "emergency.refused", Detail: t.emergDetail + " (" + t.emergAt.UTC().Format("15:04:05Z") + ")"})
	}
	conds = append(conds, t.refus.cond("invite.refused", now, refusalHold)...)
	conds = append(conds, t.rate.cond("invite.ratelimited", now, refusalHold)...)
	conds = append(conds, t.captureConds(now)...)
	t.textDecl.label = "calls carried without their text"
	conds = append(conds, t.textDecl.cond("msrp.text.declined", now, textDeclinedHold)...)
	t.over.label = "emergency calls over a limit"
	conds = append(conds, t.over.cond("calls.emergency.overlimit", now, emergencyHold)...)
	if st.LongCalls != nil { // not known: the alarm stays as it was
		managed = append(managed, "calls.long")
		if ids := *st.LongCalls; len(ids) > 0 {
			conds = append(conds, alarm.Condition{ID: "calls.long", Detail: longDetail(ids)})
		}
	}
	if st.RingingLong != nil {
		managed = append(managed, "calls.ringing.long")
		if r := *st.RingingLong; len(r) > 0 {
			conds = append(conds, alarm.Condition{ID: "calls.ringing.long", Detail: ringingDetail(r)})
		}
	}
	lc, lm := t.lost(now, st)
	conds, managed = append(conds, lc...), append(managed, lm...)
	if st.TLSKnown || len(tlsTrunks) == 0 {
		managed = append(managed, "trunk.tls")
		conds = append(conds, t.tls(now, st, tlsTrunks)...)
	}
	return conds, managed
}

// errClass says in a word what kind of failure a status that could not be used was.
func errClass(err error) string {
	switch {
	case errors.Is(err, sigstatus.ErrStale):
		return "older than " + sigstatus.MaxAge.String()
	case errors.Is(err, os.ErrNotExist):
		return "no file"
	}
	return "the file is not usable"
}

// noteEmergency records a rise of an emergency counter.
func (t *sigTracker) noteEmergency(now time.Time, st sigstatus.Status) {
	var rose string
	t.emerg, rose = risen(emergencyCounters, t.emerg, st.Counters)
	if rose != "" {
		t.emergAt, t.emergDetail = now, rose
	}
}

// noteRefusals records a rise of a counter of calls refused with a 503.
func (t *sigTracker) noteRefusals(now time.Time, st sigstatus.Status) {
	t.refus.note(now, refusalCounters, st.Counters, refusalHold)
	t.rate.note(now, rateCounters, st.Counters, refusalHold)
}

// namesOf reads the counter names back from the detail of a raised alarm.
func namesOf(detail string) map[string]bool {
	out := map[string]bool{}
	d := detail
	if _, after, ok := strings.Cut(detail, ": "); ok { // after the label
		d = after
	}
	d, _, _ = strings.Cut(d, " since ")
	for _, n := range strings.Split(d, ", ") {
		if n = strings.TrimSpace(n); n != "" {
			out[n] = true
		}
	}
	return out
}

// rises says which of the counters rose since prev and by how much, and returns the values to compare with next time. A counter that fell is the signalling service
// restarting (the table is in memory), or one that wrapped (the script resets it before its integers can): its new value is all refusals since, so it counts in full.
// The first look only sets the baseline.
func rises(names []string, prev, counters map[string]int64) (map[string]int64, map[string]int64) {
	cur, by := map[string]int64{}, map[string]int64{}
	for _, n := range names {
		v := counters[n]
		cur[n] = v
		p, ok := prev[n]
		if prev == nil || !ok {
			continue
		}
		switch {
		case v > p:
			by[n] = v - p
		case v < p && v != 0:
			by[n] = max(v, 1)
		}
	}
	return cur, by
}

// risen is rises as text, in the order of names.
func risen(names []string, prev, counters map[string]int64) (map[string]int64, string) {
	cur, by := rises(names, prev, counters)
	var rose []string
	for _, n := range names {
		if v, ok := by[n]; ok {
			rose = append(rose, fmt.Sprintf("%s +%d", n, v))
		}
	}
	return cur, strings.Join(rose, ", ")
}

// risenNames is the names of the counters that rose.
func risenNames(names []string, prev, counters map[string]int64) (map[string]int64, []string) {
	cur, by := rises(names, prev, counters)
	var rose []string
	for _, n := range names {
		if _, ok := by[n]; ok {
			rose = append(rose, n)
		}
	}
	return cur, rose
}

// tls raises trunk.tls for each TLS trunk of the configuration that has had no verified address for tlsMissingFor.
// certKey is the alarm key of a file: the alarm engine allows only a short key of plain characters, and a path has neither.
func certKey(file string) string {
	h := sha256.Sum256([]byte(file))
	return hex.EncodeToString(h[:8])
}

func (t *sigTracker) tls(now time.Time, st sigstatus.Status, trunks []string) []alarm.Condition {
	if t.missingFrom == nil {
		t.missingFrom = map[string]time.Time{}
	}
	ok := map[string]bool{}
	for _, k := range st.TLSOK {
		name, _, _ := strings.Cut(k, "|")
		ok[name] = true
	}
	var out []alarm.Condition
	seen := map[string]bool{}
	sorted := append([]string(nil), trunks...)
	sort.Strings(sorted)
	for _, name := range sorted {
		seen[name] = true
		if ok[name] {
			delete(t.missingFrom, name)
			continue
		}
		from, had := t.missingFrom[name]
		if !had {
			t.missingFrom[name], from = now, now
		}
		if now.Sub(from) >= tlsMissingFor {
			out = append(out, alarm.Condition{ID: "trunk.tls", Key: name, Detail: "no address has a verified certificate that names the trunk"})
		}
	}
	for name := range t.missingFrom {
		if !seen[name] {
			delete(t.missingFrom, name)
		}
	}
	return out
}

// NamedHost is a host name of the configuration. Key is what an alarm calls it: the name of the trunk, or the host name itself for one of the allowed sources.
type NamedHost struct {
	Key, Host string
	Trunk     bool
	// ProxySet names the set of a name that is an element of one.
	ProxySet string
	// Listed says that the trunk has sources of its own, and Covered are all addresses and networks of the configuration that calls are taken from whatever a name
	// resolves to. Calls from any other address of the name are taken only for as long as its addresses are trusted: a list may have some of them only.
	Listed  bool
	Covered []netip.Prefix
}

// believed says whether calls from it are taken because of its name.
func (h NamedHost) believed(d sigstatus.DNSName) bool {
	if len(d.Addrs) == 0 {
		return !h.Listed
	}
	return slices.ContainsFunc(d.Addrs, func(a string) bool {
		ip, err := netip.ParseAddr(a)
		return err == nil && !slices.ContainsFunc(h.Covered, func(p netip.Prefix) bool { return p.Contains(ip) })
	})
}

var dnsIDs = []string{"trunk.dns", "source.dns", "dns.trust_ending", "dns.trust_ended"}

// dns raises the alarms of the host names that do not resolve: that it is so (soon when no address is known, and after some minutes when the last known ones are in
// use: one lookup that failed is nothing), that calls from the last known addresses will soon be refused, and that they are. They are separate alarms because a
// changed text notifies nobody. The last one is the resolver's own: it has not finished a run for too long, and every address will lapse.
func (t *sigTracker) dns(now time.Time, st sigstatus.Status, err error, named []NamedHost) (conds []alarm.Condition, managed []string) {
	if err != nil {
		return nil, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	managed = []string{"dns.stalled", "dns.not_kept"}
	if len(named) == 0 || !st.Kamailio.Active || st.DNSKnown && now.Sub(st.DNSRun) <= dnsRunWithin {
		t.dnsStall = time.Time{}
	} else if t.dnsStall.IsZero() {
		t.dnsStall = now
	}
	if !t.dnsStall.IsZero() && now.Sub(t.dnsStall) >= dnsStallFor {
		since := "it has never finished a run"
		if !st.DNSRun.IsZero() {
			since = "its last complete run was at " + clockText(st.DNSRun)
		}
		conds = append(conds, alarm.Condition{ID: "dns.stalled", Detail: since + ": calls from the addresses of host names are refused an hour after it"})
	}
	if len(named) > 0 && !st.DNSUnkept.IsZero() && now.Sub(st.DNSUnkept) >= dnsLastKnownFor {
		conds = append(conds, alarm.Condition{ID: "dns.not_kept", Detail: "since " + clockText(st.DNSUnkept) + ": they are kept in memory, and trust in them goes on, until the host restarts"})
	}
	if !st.DNSKnown && len(named) > 0 {
		return conds, managed
	}
	if t.dnsFrom == nil {
		t.dnsFrom = map[string]time.Time{}
	}
	bad := map[string]bool{}
	for _, h := range named {
		d, ok := st.DNS[h.Host]
		if !ok || d.State == sigstatus.DNSResolved {
			continue
		}
		bad[h.Key] = true
		if _, had := t.dnsFrom[h.Key]; !had {
			t.dnsFrom[h.Key] = now
		}
		conds = append(conds, dnsConditions(now, now.Sub(t.dnsFrom[h.Key]), h, d)...)
	}
	maps.DeleteFunc(t.dnsFrom, func(key string, _ time.Time) bool { return !bad[key] })
	return conds, append(managed, dnsIDs...)
}

// dnsConditions are the alarms of one host name that has not resolved for so long.
func dnsConditions(now time.Time, age time.Duration, h NamedHost, d sigstatus.DNSName) (conds []alarm.Condition) {
	why := "no name server answers for " + h.Host
	if d.Gone {
		why = "the name server says that " + h.Host + " has no address"
		if d.Full != "" { // it relied on the search list, which is not used for a name with a dot
			why += ", and " + d.Full + " has one: write the name in full"
		}
	}
	id, remedy := "source.dns", "enter its addresses under security.allowed_sources"
	if h.Trunk {
		id, remedy = "trunk.dns", "enter its addresses under sources of the trunk"
	}
	if h.ProxySet != "" {
		remedy = "enter its addresses as elements of proxy set " + h.ProxySet
	}
	if d.Old != "" {
		why += ", and the name moved shortly before: from " + d.Old + " to " + d.Use
	}
	believed := h.believed(d)
	trusted := believed && !d.FromEnd.IsZero()
	ended := trusted && !now.Before(d.FromEnd)
	from := ""
	switch {
	case ended:
		from = "; calls from it, 911 included, are refused since " + clockText(d.FromEnd)
	case trusted:
		from = "; calls from it, 911 included, are refused from " + clockText(d.FromEnd) + " on: " + remedy
	case believed:
		from = "; no address of it is known, so calls from it, 911 included, are refused: " + remedy
	}
	switch {
	case h.Trunk && d.State == sigstatus.DNSNone && age >= dnsNoneFor:
		conds = append(conds, alarm.Condition{ID: id, Key: h.Key, Detail: why + "; no address is known: calls are not sent to the trunk" + from})
	case h.Trunk && d.Old != "" && age >= dnsLastKnownFor:
		conds = append(conds, alarm.Condition{ID: id, Key: h.Key, Detail: why + "; calls go to " + d.Use + ", and to " + d.Old + " when that does not answer, until a name server answers" + from})
	case h.Trunk && age >= dnsLastKnownFor:
		conds = append(conds, alarm.Condition{ID: id, Key: h.Key, Detail: why + "; calls go to its last known address until " + clockText(d.SendEnd) + from})
	case !h.Trunk && age >= dnsLastKnownFor:
		conds = append(conds, alarm.Condition{ID: id, Key: h.Key, Detail: why + from})
	}
	if !trusted || age < dnsLastKnownFor {
		return conds
	}
	if ended {
		return append(conds, alarm.Condition{ID: "dns.trust_ended", Key: h.Key, Detail: why + ": calls from it, 911 included, are refused since " + clockText(d.FromEnd) + "; " + remedy})
	}
	if d.FromEnd.Sub(now) <= dnsEndingWithin {
		conds = append(conds, alarm.Condition{ID: "dns.trust_ending", Key: h.Key, Detail: why + ": calls from it, 911 included, are refused from " + clockText(d.FromEnd) + " on; " + remedy})
	}
	return conds
}

func clockText(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// lost decides the alarms of the LoST sidecar from the block of the status. They are managed while the status has the block, and for one look after it went
// (the sidecar was taken out of the configuration: its alarms end, and what was counted is forgotten).
func (t *sigTracker) lost(now time.Time, st sigstatus.Status) (conds []alarm.Condition, managed []string) {
	l := st.Lost
	if l == nil || !l.Configured {
		if !t.lostSeen {
			return nil, nil
		}
		t.lostSeen, t.lostRaised, t.lostBad, t.lostGood = false, false, 0, 0
		t.lostRoute, t.lostUnmap = run{label: "default routing"}, run{label: "LoST mapping"}
		return nil, lostIDs
	}
	t.lostSeen = true
	t.lostRoute.label, t.lostUnmap.label = "default routing", "LoST mapping"
	// the sidecar: three polls that say it is not reachable raise the alarm and three that say it is clear it (a restart of the sidecar, or of the one server
	// that was answering, is not an incident)
	bad, why := !l.Up, "the LoST sidecar does not answer"
	if l.Up && l.MetricsOK && l.Servers > 0 && l.Unavailable >= l.Servers {
		bad, why = true, "every LoST server is unavailable"
	}
	switch {
	case bad:
		t.lostBad, t.lostGood = min(t.lostBad+1, lostPolls), 0
		if t.lostBad >= lostPolls {
			t.lostRaised, t.lostWhy = true, why
		}
	case t.lostRaised:
		t.lostGood++
		if t.lostGood >= lostPolls {
			t.lostRaised, t.lostBad, t.lostGood = false, 0, 0
		}
	default:
		t.lostBad = 0
	}
	if t.lostRaised {
		conds = append(conds, alarm.Condition{ID: "lost.unreachable", Detail: t.lostWhy})
	}
	// the calls: counters that were not read are not counters that fell, so a source that gave none is not looked at
	if l.MetricsOK {
		t.lostRoute.note(now, lostRoutingOutcomes, l.Outcomes, lostRoutingHold)
		t.lostUnmap.note(now, lostUnmappedOutcomes, l.Outcomes, lostUnmappedHold)
	}
	if st.CountersOK {
		t.lostRoute.note(now, lostRoutingKamailio, st.Counters, lostRoutingHold)
	}
	conds = append(conds, t.lostRoute.cond("lost.default_routing", now, lostRoutingHold)...)
	conds = append(conds, t.lostUnmap.cond("lost.unmapped_uri", now, lostUnmappedHold)...)
	return conds, lostIDs
}

// mediaCond is an alarm about the sources of media, with the calls it concerns.
func mediaCond(id string, r relay.MediaReport) []alarm.Condition {
	if r.Now <= 0 {
		return nil
	}
	d := fmt.Sprintf("%d calls", r.Now)
	if r.Now == 1 {
		d = "1 call"
	}
	d += " since " + r.Since.UTC().Format("15:04:05Z") + ": " + strings.Join(r.Names, ", ")
	if more := r.Now - len(r.Names); more > 0 {
		d += fmt.Sprintf(" and %d more", more)
	}
	return []alarm.Condition{{ID: id, Detail: d}}
}
