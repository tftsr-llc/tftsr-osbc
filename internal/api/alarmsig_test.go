// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func ids(cs []alarm.Condition) string {
	var out []string
	for _, c := range cs {
		k := c.ID
		if c.Key != "" {
			k += "/" + c.Key
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func up() sigstatus.Status {
	return sigstatus.Status{Version: 1, Kamailio: sigstatus.Service{Present: true, Active: true, State: "active"}, Relay: sigstatus.Service{Present: true, Active: true, State: "active"},
		CountersOK: true, Counters: map[string]int64{},
		// listed far into the future: the tests below move the clock about, and are not about the listing of the dialogs
		Dialogs: &sigstatus.DialogsInfo{Time: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)}, Calls: &keepcalls.Now{}}
}

func TestADownServiceAndAMissingStatusAreAlarms(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	if c, m := tr.conditions(now, up(), nil, nil); ids(c) != "" || len(m) < 5 {
		t.Errorf("a healthy service: %s %v", ids(c), m)
	}
	st := up()
	st.Kamailio = sigstatus.Service{Present: true, State: "failed"}
	st.Relay = sigstatus.Service{Present: true, State: "inactive"}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "media.relay.down,signalling.down" {
		t.Errorf("%s", ids(c))
	}
	st.Relay = sigstatus.Service{} // a relay on another host has no unit here
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "signalling.down" {
		t.Errorf("%s", ids(c))
	}
	for _, err := range []error{sigstatus.ErrStale, errors.New("no such file")} {
		c, m := tr.conditions(now, sigstatus.Status{}, err, nil)
		if len(m) != 1 || m[0] != "signalling.status.unknown" || ids(c) != "signalling.status.unknown" {
			t.Errorf("%v: %s %v", err, ids(c), m)
		}
	}
}

func TestARestartLoopIsSeenFromTheCountOfRestarts(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Kamailio.Restarts = 5
	tr.conditions(now, st, nil, nil) // the first look is the baseline: restarts from before are not a loop
	for i := 1; i <= 2; i++ {
		now = now.Add(time.Minute)
		st.Kamailio.Restarts++
		if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
			t.Fatalf("restart %d: %s", i, ids(c))
		}
	}
	now = now.Add(time.Minute)
	st.Kamailio.Restarts++
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "signalling.restarting" {
		t.Fatalf("the third: %s", ids(c))
	}
	// it ends when the restarts stop and the window passes
	now = now.Add(restartWindow + time.Minute)
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Errorf("after the window: %s", ids(c))
	}
	// a count that fell is a manual restart of systemd's counter, not a loop
	st.Kamailio.Restarts = 0
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
}

// One crash of the media relay takes the audio of every call, and systemd has it running again in seconds: no look at its state would show it, the count of
// restarts does.
func TestAMediaRelayThatCrashedIsAnAlarmThoughItRunsAgain(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Relay.Restarts = 2
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" { // the baseline
		t.Fatalf("%s", ids(c))
	}
	now = now.Add(time.Minute)
	st.Relay.Restarts = 3
	c, m := tr.conditions(now, st, nil, nil)
	if ids(c) != "media.relay.crashed" || !slices.Contains(m, "media.relay.crashed") {
		t.Fatalf("%s (managed %v)", ids(c), m)
	}
	if want := "ended unexpectedly 1 time since 12:01:00Z: the calls of that moment lost their audio"; c[0].Detail != want {
		t.Errorf("%q, want %q", c[0].Detail, want)
	}
	now = now.Add(time.Minute)
	st.Relay.Restarts = 5
	if c, _ = tr.conditions(now, st, nil, nil); len(c) != 1 || !strings.Contains(c[0].Detail, "3 times since 12:01:00Z") {
		t.Errorf("%+v", c)
	}
	// a restart of this service keeps it for another hold, and a restart by hand (the count falls) is no crash
	var again sigTracker
	again.seed(now, []alarm.Alarm{{ID: "media.relay.crashed", Detail: c[0].Detail}})
	st.Relay.Restarts = 0
	if c, _ = again.conditions(now.Add(time.Minute), st, nil, nil); ids(c) != "media.relay.crashed" || !strings.Contains(c[0].Detail, "3 times since 12:01:00Z") {
		t.Errorf("after a restart of the service: %+v", c)
	}
	if c, _ = tr.conditions(now.Add(relayCrashHold-time.Minute), st, nil, nil); ids(c) != "media.relay.crashed" {
		t.Errorf("within the hold: %s", ids(c))
	}
	if c, _ = tr.conditions(now.Add(relayCrashHold+time.Minute), st, nil, nil); ids(c) != "" {
		t.Errorf("after the hold: %s", ids(c))
	}
}

func TestARefusedEmergencyCallIsAnAlarmForAWhile(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Counters = map[string]int64{"emergency_refused_cap": 4, "tls_gate_refused": 100} // before this service looked: a baseline, and other counters do not count
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Fatalf("the baseline: %s", ids(c))
	}
	now = now.Add(30 * time.Second)
	st.Counters = map[string]int64{"emergency_refused_cap": 6, "tls_gate_refused": 200}
	c, _ := tr.conditions(now, st, nil, nil)
	if ids(c) != "emergency.refused" || !strings.Contains(c[0].Detail, "emergency_refused_cap +2") {
		t.Fatalf("%s %+v", ids(c), c)
	}
	now = now.Add(emergencyHold - time.Minute)
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "emergency.refused" {
		t.Errorf("held: %s", ids(c))
	}
	now = now.Add(2 * time.Minute)
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Errorf("after the hold: %s", ids(c))
	}
	// a counter that fell: the signalling service restarted; not a refusal
	st.Counters = map[string]int64{"emergency_refused_cap": 0}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
	// counters that could not be read are unknown: an alarm says so, and an emergency alarm in its hold is not cleared by it
	st.CountersOK, st.Counters = false, nil
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "signalling.counters.unknown" {
		t.Errorf("%s", ids(c))
	}
}

func TestARefusalRightAfterARestartOfTheSignallingServiceIsSeen(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Counters = map[string]int64{"tls_gate_refused_emergency": 3}
	tr.conditions(now, st, nil, nil)
	now = now.Add(time.Hour) // an hour later: it restarted, and two emergency calls were refused before its first probe passed
	st.Counters = map[string]int64{"tls_gate_refused_emergency": 2}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "emergency.refused" {
		t.Errorf("%s", ids(c))
	}
	// the alarm is held while the counters cannot be read
	now = now.Add(time.Minute)
	st.CountersOK = false
	c, m := tr.conditions(now, st, nil, nil)
	if !strings.Contains(ids(c), "emergency.refused") {
		t.Errorf("held: %s", ids(c))
	}
	_ = m
}

func TestAfterARestartOfTheManagementServiceWhatWasRaisedIsNotClearedAtOnce(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	tr.seed(now, []alarm.Alarm{{ID: "emergency.refused", Detail: "x +1 (11:59:00Z) (11:58:00Z)"}, {ID: "trunk.tls", Key: "pbx"}, {ID: "signalling.restarting"}})
	st := up()
	st.TLSKnown = true
	trunks := []string{"pbx"}
	c, _ := tr.conditions(now, st, nil, trunks)
	if ids(c) != "emergency.refused,signalling.restarting,trunk.tls/pbx" {
		t.Errorf("%s", ids(c))
	}
	for _, x := range c {
		if x.ID == "emergency.refused" && strings.Count(x.Detail, "(") != 1 {
			t.Errorf("the time was added again: %q", x.Detail)
		}
	}
	// seeding is once: a second call changes nothing
	tr.seed(now.Add(time.Hour), nil)
	// and they end when their conditions have passed
	now = now.Add(restartWindow + emergencyHold)
	st.TLSOK = []string{"pbx|203.0.113.5:5061"}
	st.TLSKnown = true
	if c, _ := tr.conditions(now, st, nil, trunks); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
}

func TestATLSTableThatIsNotThereSpeaksForNothingUnlessThereAreNoTLSTrunks(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up() // TLSKnown false: no table
	has := func(m []string, id string) bool {
		for _, x := range m {
			if x == id {
				return true
			}
		}
		return false
	}
	if _, m := tr.conditions(now, st, nil, []string{"pbx"}); has(m, "trunk.tls") {
		t.Error("trunk.tls is managed with no table to say anything about the trunks")
	}
	if _, m := tr.conditions(now, st, nil, nil); !has(m, "trunk.tls") {
		t.Error("with no TLS trunk a leftover alarm for one could never clear")
	}
}

func TestATLSTrunkWithNoVerifiedAddressIsAnAlarmAfterAMinute(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	trunks := []string{"pbx", "carrier"}
	st.TLSKnown = true
	st.TLSOK = []string{"carrier|203.0.113.5:5061"}
	if c, _ := tr.conditions(now, st, nil, trunks); ids(c) != "" {
		t.Fatalf("at the start: %s", ids(c))
	}
	now = now.Add(tlsMissingFor)
	if c, _ := tr.conditions(now, st, nil, trunks); ids(c) != "trunk.tls/pbx" {
		t.Fatalf("%s", ids(c))
	}
	st.TLSOK = append(st.TLSOK, "pbx") // an entry of a trunk without alternates is the trunk's name
	if c, _ := tr.conditions(now, st, nil, trunks); ids(c) != "" {
		t.Errorf("verified: %s", ids(c))
	}
	// a trunk that left the configuration is forgotten
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" || len(tr.missingFrom) != 0 {
		t.Errorf("%s %v", ids(c), tr.missingFrom)
	}
}

// The alarms of a host name through an outage of DNS: each step is an alarm of its own, and the times in the texts stand still.
func TestTheAlarmsOfAHostNameThatDoesNotResolve(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	begin := now
	var tr sigTracker
	covered := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("198.51.100.0/24")}
	named := []NamedHost{{Key: "one", Host: "one.example.com", Trunk: true, Covered: covered}, {Key: "fixed", Host: "fixed.example.com", Trunk: true, Listed: true, Covered: covered},
		{Key: "never", Host: "never.example.com", Trunk: true}, {Key: "psap.example.com", Host: "psap.example.com"}}
	st := up()
	st.DNSKnown = true
	outage := sigstatus.DNSName{State: sigstatus.DNSLastKnown, SendEnd: now.Add(7 * 24 * time.Hour), FromEnd: now.Add(24 * time.Hour)}
	fixed := outage
	fixed.Addrs, outage.Addrs = []string{"192.0.2.1", "198.51.100.7"}, []string{"192.0.2.1", "203.0.113.7"} // the list has one of the two
	st.DNS = map[string]sigstatus.DNSName{"one.example.com": outage, "fixed.example.com": fixed, "never.example.com": {State: sigstatus.DNSNone, Gone: true, Full: "never.example.com.corp.example"}, "psap.example.com": outage}
	look := func(after time.Duration, want string) []alarm.Condition {
		t.Helper()
		now = begin.Add(after)
		st.DNSRun = now
		c, m := tr.dns(now, st, nil, named)
		if ids(c) != want || len(m) != 6 {
			t.Errorf("after %v: %s, managed %v; want %q", after, ids(c), m, want)
		}
		return c
	}
	says := func(c []alarm.Condition, id string, want ...string) {
		t.Helper()
		for _, x := range c {
			if x.ID+"/"+x.Key == id {
				for _, w := range want {
					if !strings.Contains(x.Detail, w) {
						t.Errorf("%s lacks %q: %q", id, w, x.Detail)
					}
				}
			}
		}
	}
	look(0, "")
	says(look(time.Minute, "trunk.dns/never"), "trunk.dns/never", "the name server says that never.example.com has no address, and never.example.com.corp.example has one: write the name in full; no address is known", "calls are not sent to the trunk", "calls from it, 911 included, are refused")
	const standing = "source.dns/psap.example.com,trunk.dns/fixed,trunk.dns/never,trunk.dns/one"
	c := look(5*time.Minute, standing)
	says(c, "trunk.dns/one", "no name server answers for one.example.com", "calls go to its last known address until 2026-12-08 12:00 UTC", "refused from 2026-12-02 12:00 UTC on", "sources of the trunk")
	says(c, "source.dns/psap.example.com", "refused from 2026-12-02 12:00 UTC on", "security.allowed_sources")
	for _, x := range c {
		if x.Key == "fixed" && strings.Contains(x.Detail, "refused") {
			t.Errorf("the calls of a trunk with sources go on: %q", x.Detail)
		}
	}
	if d := look(17*time.Hour, standing); !reflect.DeepEqual(c, d) {
		t.Errorf("the texts changed:\n%v\n%v", c, d)
	}
	says(look(18*time.Hour, "dns.trust_ending/one,dns.trust_ending/psap.example.com,"+standing), "dns.trust_ending/one", "no name server answers for one.example.com", "911 included", "from 2026-12-02 12:00 UTC on", "sources of the trunk")
	says(look(24*time.Hour, "dns.trust_ended/one,dns.trust_ended/psap.example.com,"+standing), "dns.trust_ended/psap.example.com", "911 included, are refused since 2026-12-02 12:00 UTC", "security.allowed_sources")

	// what stood before a restart of this service goes on standing
	var again sigTracker
	again.seed(now, []alarm.Alarm{{ID: "dns.trust_ended", Key: "one"}})
	if c, _ := again.dns(now, st, nil, named); ids(c) != "dns.trust_ended/one,trunk.dns/one" {
		t.Errorf("after a restart: %s", ids(c))
	}

	for k := range st.DNS {
		st.DNS[k] = sigstatus.DNSName{State: sigstatus.DNSResolved}
	}
	look(25*time.Hour, "")
	if len(tr.dnsFrom) != 0 {
		t.Errorf("%v", tr.dnsFrom)
	}
	if _, m := tr.dns(now, st, sigstatus.ErrStale, named); len(m) != 0 {
		t.Errorf("managed %v without a status", m)
	}
	if c, m := tr.dns(now, st, nil, nil); len(c) != 0 || len(m) != 6 {
		t.Errorf("a leftover alarm could never clear: %v", m)
	}
}

// A trunk whose own list has some of the addresses of its name only: the calls from the others end with the trust.
func TestAListOfSourcesThatIsNotWholeDoesNotHideTheEndOfTheTrust(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	h := NamedHost{Key: "one", Host: "one.example.com", Trunk: true, Listed: true, Covered: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}}
	for _, c := range []struct {
		addrs string
		end   time.Duration
		want  string
	}{
		{"192.0.2.1 192.0.2.2", time.Hour, "dns.trust_ending/one,trunk.dns/one"}, {"192.0.2.1 192.0.2.2", -time.Hour, "dns.trust_ended/one,trunk.dns/one"},
		{"192.0.2.1", time.Hour, "trunk.dns/one"}, {"", time.Hour, "trunk.dns/one"},
	} {
		got := dnsConditions(now, time.Hour, h, sigstatus.DNSName{State: sigstatus.DNSLastKnown, SendEnd: now.Add(time.Hour), FromEnd: now.Add(c.end), Addrs: strings.Fields(c.addrs)})
		if ids(got) != c.want {
			t.Errorf("%+v: %s", c, ids(got))
		}
	}
}

// The name moved shortly before the outage: the alarm has both addresses, so that whoever reads it can ask the carrier which one is right.
func TestTheAlarmOfANameThatMovedBeforeTheOutageHasBothAddresses(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	d := sigstatus.DNSName{State: sigstatus.DNSLastKnown, SendEnd: now.Add(time.Hour), FromEnd: now.Add(9 * time.Hour), Addrs: []string{"192.0.2.2"}, Use: "192.0.2.2", Old: "192.0.2.1"}
	c := dnsConditions(now, time.Hour, NamedHost{Key: "one", Host: "one.example.com", Trunk: true}, d)
	const want = "no name server answers for one.example.com, and the name moved shortly before: from 192.0.2.1 to 192.0.2.2; calls go to 192.0.2.2, and to 192.0.2.1 when that does not answer, until a name server answers; calls from it"
	if len(c) != 1 || !strings.HasPrefix(c[0].Detail, want) {
		t.Errorf("%+v", c)
	}
}

func TestADiskThatDoesNotKeepTheAddressesIsAnAlarm(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.DNSKnown, st.DNSRun = true, now
	for since, want := range map[time.Duration]string{time.Minute: "", 6 * time.Minute: "dns.not_kept"} {
		st.DNSUnkept = now.Add(-since)
		if c, _ := tr.dns(now, st, nil, []NamedHost{{Key: "one", Host: "one.example.com", Trunk: true}}); ids(c) != want {
			t.Errorf("%v: %s", since, ids(c))
		}
	}
}

// A resolver that hangs, or that never ran, is an alarm: nothing else would show it until the addresses lapse. A jump of the clock is not one.
func TestAResolverThatStoppedIsAnAlarm(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	named := []NamedHost{{Key: "one", Host: "one.example.com", Trunk: true}}
	for _, known := range []bool{true, false} {
		var tr sigTracker
		st := up()
		st.DNSKnown = known
		if known {
			st.DNSRun = now.Add(-6 * time.Minute)
		}
		for _, step := range []struct {
			after time.Duration
			want  string
		}{{0, ""}, {time.Minute, ""}, {2 * time.Minute, "dns.stalled"}} {
			if c, _ := tr.dns(now.Add(step.after), st, nil, named); ids(c) != step.want {
				t.Errorf("known %v after %v: %s", known, step.after, ids(c))
			}
		}
		st.DNSKnown, st.DNSRun = true, now.Add(2*time.Minute)
		if c, _ := tr.dns(now.Add(3*time.Minute), st, nil, named); ids(c) != "" {
			t.Errorf("it ran again: %s", ids(c))
		}
		st.DNSRun, st.Kamailio.Active = time.Time{}, false
		for _, after := range []time.Duration{4 * time.Minute, 10 * time.Minute} {
			if c, _ := tr.dns(now.Add(after), st, nil, named); ids(c) != "" {
				t.Errorf("a node whose signalling service does not run: %s", ids(c))
			}
		}
	}
}

func TestTheSignallingAlarmsAreSyncedOnlyWhileTheStatusIsCurrent(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	st, serr := up(), error(nil)
	st.Kamailio = sigstatus.Service{Present: true, State: "failed"}
	st.CountersOK = false
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.Signalling = func() (sigstatus.Status, error) { return st, serr }
	})
	_ = h.srv.SyncAlarms()
	if a := e.Active(); len(a) != 1 || a[0].ID != "signalling.down" {
		t.Fatalf("%+v", a)
	}
	// the status goes stale: the alarm that was raised stays, and the missing status is itself an alarm
	serr = sigstatus.ErrStale
	_ = h.srv.SyncAlarms()
	got := map[string]bool{}
	for _, a := range e.Active() {
		got[a.ID] = true
	}
	if !got["signalling.down"] || !got["signalling.status.unknown"] {
		t.Errorf("%v", got)
	}
	// the status is current and the service is up: both end
	serr, st = nil, up()
	_ = h.srv.SyncAlarms()
	if a := e.Active(); len(a) != 0 {
		t.Errorf("%+v", a)
	}
	for _, id := range append(append([]string(nil), signallingIDs...), "trunk.tls") {
		if _, ok := alarm.Lookup(id); !ok {
			t.Errorf("%s is not in the catalogue", id)
		}
	}
}

func TestTheRelaysPortsRaiseAnAlarmAtSeventyAndAnotherAtNinetyPercent(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	at := func(p int) (string, []string) {
		st := up()
		st.Ports = &sigstatus.PortUsage{Used: p * 100, Total: 10000, Percent: p}
		c, m := tr.conditions(now, st, nil, nil)
		return ids(c), m
	}
	if got, _ := at(69); got != "" {
		t.Errorf("69%%: %q", got)
	}
	if got, _ := at(70); got != "media.ports.high" {
		t.Errorf("70%%: %q", got)
	}
	if got, _ := at(89); got != "media.ports.high" {
		t.Errorf("89%%: %q", got)
	}
	if got, _ := at(90); got != "media.ports.critical,media.ports.high" {
		t.Errorf("90%%: %q (the worse one adds to the first: the end of the first is not news when things got worse)", got)
	}
	// a use that hovers at a threshold does not raise and clear every half minute
	for _, step := range []struct {
		p    int
		want string
	}{{86, "media.ports.critical,media.ports.high"}, {84, "media.ports.high"}, {66, "media.ports.high"}, {64, ""}} { // in this order: the state carries
		if got, _ := at(step.p); got != step.want {
			t.Errorf("falling to %d%%: %q, want %q", step.p, got, step.want)
		}
	}
	if got, _ := at(69); got != "" {
		t.Errorf("69%% after the alarm ended: %q", got)
	}
	// unknown ports are not an alarm and do not clear one
	st := up()
	c, m := tr.conditions(now, st, nil, nil)
	if ids(c) != "" || strings.Contains(strings.Join(m, ","), "media.ports") {
		t.Errorf("unknown ports: %q %v", ids(c), m)
	}
}

func TestAPortAlarmThatWasRaisedBeforeARestartDoesNotFlapAtTheFirstStatus(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	tr.seed(now, []alarm.Alarm{{ID: "media.ports.critical"}, {ID: "media.ports.high"}})
	st := up()
	st.Ports = &sigstatus.PortUsage{Used: 8700, Total: 10000, Percent: 87}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "media.ports.critical,media.ports.high" {
		t.Errorf("87%% after a restart with critical raised: %q (it ends below 85%%)", ids(c))
	}
	var tr2 sigTracker
	tr2.seed(now, []alarm.Alarm{{ID: "media.ports.high"}})
	st.Ports = &sigstatus.PortUsage{Used: 6700, Total: 10000, Percent: 67}
	if c, _ := tr2.conditions(now, st, nil, nil); ids(c) != "media.ports.high" {
		t.Errorf("67%% with high raised: %q", ids(c))
	}
}

func TestThePortAlarmsEndWhenThereIsNoRelayOnTheHostAnyMore(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Relay = sigstatus.Service{} // the unit is gone
	c, m := tr.conditions(now, st, nil, nil)
	if ids(c) != "" || !strings.Contains(strings.Join(m, ","), "media.ports.high") || !strings.Contains(strings.Join(m, ","), "media.ports.critical") {
		t.Errorf("a status with no relay speaks for the port alarms and says none: %q %v", ids(c), m)
	}
}

func TestAnAlarmSaysWhenTheDialogsHaveNotBeenListedForAWhile(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	at := func(d time.Duration, listed bool) string {
		s := st
		s.Dialogs = nil
		if listed {
			s.Dialogs = &sigstatus.DialogsInfo{Time: t0.Add(d), Count: 3}
		}
		c, _ := tr.conditions(t0.Add(d), s, nil, nil)
		return ids(c)
	}
	if got := at(0, true); got != "" {
		t.Errorf("listed: %q", got)
	}
	if got := at(4*time.Minute, false); got != "" {
		t.Errorf("not listed for four minutes: %q", got)
	}
	if got := at(6*time.Minute, false); got != "media.reaper.stalled" {
		t.Errorf("not listed for six minutes: %q", got)
	}
	if got := at(7*time.Minute, true); got != "" {
		t.Errorf("listed again: %q", got)
	}
	// a service that is down lists nothing: that is signalling.down, not this
	down := up()
	down.Kamailio = sigstatus.Service{Present: true, State: "failed"}
	if c, _ := tr.conditions(t0.Add(20*time.Minute), down, nil, nil); strings.Contains(ids(c), "media.reaper.stalled") {
		t.Errorf("%q", ids(c))
	}
	// and a host with no relay has nothing to reap
	norelay := up()
	norelay.Relay = sigstatus.Service{}
	if c, _ := tr.conditions(t0.Add(40*time.Minute), norelay, nil, nil); strings.Contains(ids(c), "media.reaper.stalled") {
		t.Errorf("%q", ids(c))
	}
}

func TestCertificateAlarmsAreRaisedBytheRealEngineAndEndWhenTheFileIsRenewed(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	var tr sigTracker
	st := up()
	st.CertsKnown = true
	st.Certs = []sigstatus.CertInfo{
		{File: "/etc/osbc/tls/ok.crt", Role: "certificate", Subject: "ok", Fingerprint: "00000000000000a1", NotAfter: now.Add(90 * 24 * time.Hour)},
		{File: "/etc/osbc/tls/a very long name with spaces " + strings.Repeat("x", 80) + ".crt", Role: "certificate", Subject: "soon CN", Fingerprint: "00000000000000a2", NotAfter: now.Add(29 * 24 * time.Hour)},
		{File: "/etc/osbc/tls/same.crt", Role: "certificate", Subject: "", Fingerprint: "00000000000000a3", NotAfter: now.Add(-time.Hour)},
		{File: "/etc/osbc/tls/same.crt", Role: "certificate", Subject: "", Fingerprint: "00000000000000a4", NotAfter: now.Add(-time.Hour)},
		{File: "/etc/osbc/tls/bad.crt", Role: "certificate", Error: "no certificate"},
		// a carrier's bundle with an expired root and a valid one: nothing to alarm; a bundle all of whose certificates have ended: one alarm
		{File: "/etc/osbc/tls/carrier.pem", Role: "ca", Subject: "old root", Fingerprint: "00000000000000b1", NotAfter: now.Add(-time.Hour)},
		{File: "/etc/osbc/tls/carrier.pem", Role: "ca", Subject: "new root", Fingerprint: "00000000000000b2", NotAfter: now.Add(3000 * 24 * time.Hour)},
		{File: "/etc/osbc/tls/dead.pem", Role: "ca", Subject: "r1", Fingerprint: "00000000000000c1", NotAfter: now.Add(-time.Hour)},
		{File: "/etc/osbc/tls/dead.pem", Role: "ca", Subject: "r2", Fingerprint: "00000000000000c2", NotAfter: now.Add(-2 * time.Hour)},
	}
	conds, managed := tr.conditions(now, st, nil, nil)
	if err := e.Sync(managed, conds); err != nil {
		t.Fatalf("the alarm engine refuses a condition: %v", err)
	}
	got := map[string]int{}
	for _, a := range e.Active() {
		if strings.HasPrefix(a.ID, "tls.cert.") {
			got[a.ID]++
		}
	}
	if got["tls.cert.expiring"] != 1 || got["tls.cert.expired"] != 3 || got["tls.cert.unreadable"] != 1 {
		t.Fatalf("%v", got)
	}
	// renewed: every alarm ends
	st.Certs = []sigstatus.CertInfo{{File: "/etc/osbc/tls/ok.crt", Role: "certificate", Subject: "ok", Fingerprint: "00000000000000a9", NotAfter: now.Add(400 * 24 * time.Hour)}}
	conds, managed = tr.conditions(now, st, nil, nil)
	if err := e.Sync(managed, conds); err != nil || len(e.Active()) != 0 {
		t.Fatalf("%v %+v", err, e.Active())
	}
	// TLS removed from the configuration: the status is known and holds no certificates, so a raised alarm ends too
	st.Certs = []sigstatus.CertInfo{{File: "/etc/osbc/tls/x.crt", Role: "certificate", Fingerprint: "00000000000000a8", NotAfter: now.Add(time.Hour)}}
	conds, managed = tr.conditions(now, st, nil, nil)
	_ = e.Sync(managed, conds)
	st.Certs = nil
	conds, managed = tr.conditions(now, st, nil, nil)
	if err := e.Sync(managed, conds); err != nil || len(e.Active()) != 0 {
		t.Fatalf("%v %+v", err, e.Active())
	}
	// a configuration that could not be read is not known: nothing is managed, so nothing is cleared
	st.CertsKnown = false
	if _, m := tr.conditions(now, st, nil, nil); strings.Contains(strings.Join(m, ","), "tls.cert") {
		t.Errorf("%v", m)
	}
}

func TestAPlannedStopIsNoAlarmUntilItLastsTooLong(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	tr.conditions(now, up(), nil, nil)
	st := up()
	st.Kamailio = sigstatus.Service{Present: true, Changing: true, State: "deactivating"}
	for _, s := range []struct {
		after time.Duration
		want  string
	}{{30 * time.Second, ""}, {keepcalls.LongestWait, ""}, {4 * time.Minute, "signalling.down"}} {
		if c, _ := tr.conditions(now.Add(s.after), st, nil, nil); ids(c) != s.want {
			t.Errorf("after %v: %q, want %q", s.after, ids(c), s.want)
		}
	}
	tr.conditions(now.Add(5*time.Minute), up(), nil, nil)
	if c, _ := tr.conditions(now.Add(6*time.Minute), st, nil, nil); ids(c) != "" {
		t.Errorf("the next one: %q", ids(c))
	}
	if changingAfter <= keepcalls.LongestWait {
		t.Error("a wait that goes on to its end is an alarm")
	}
}

func TestTheSignallingServicesSharedMemoryRaisesAlarmsWithHysteresis(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	at := func(p int) string {
		st.Shmem = &sigstatus.MemUsage{Used: int64(p), Total: 100, Percent: p}
		c, m := tr.conditions(now, st, nil, nil)
		if !strings.Contains(strings.Join(m, ","), "signalling.memory.high") {
			t.Fatalf("not managed: %v", m)
		}
		return ids(c)
	}
	steps := []struct {
		p    int
		want string
	}{{50, ""}, {79, ""}, {80, "signalling.memory.high"}, {77, "signalling.memory.high"}, {74, ""}, {95, "signalling.memory.critical,signalling.memory.high"}, {86, "signalling.memory.critical,signalling.memory.high"}, {84, "signalling.memory.high"}, {70, ""}}
	for _, s := range steps {
		if got := at(s.p); got != s.want {
			t.Errorf("%d%%: %q, want %q", s.p, got, s.want)
		}
	}
	st.Shmem = nil // unknown is neither an alarm nor an end of one
	if _, m := tr.conditions(now, st, nil, nil); strings.Contains(strings.Join(m, ","), "signalling.memory") {
		t.Errorf("%v", m)
	}
}

func TestAMemoryAlarmThatWasRaisedBeforeARestartDoesNotFlapAndEndsWithTheService(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	tr.seed(now, []alarm.Alarm{{ID: "signalling.memory.critical"}, {ID: "signalling.memory.high"}})
	st := up()
	st.Shmem = &sigstatus.MemUsage{Used: 87, Total: 100, Percent: 87}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "signalling.memory.critical,signalling.memory.high" {
		t.Errorf("87%% after a restart with critical raised: %q", ids(c))
	}
	var tr2 sigTracker
	tr2.seed(now, []alarm.Alarm{{ID: "signalling.memory.high"}})
	st.Shmem = &sigstatus.MemUsage{Used: 77, Total: 100, Percent: 77}
	if c, _ := tr2.conditions(now, st, nil, nil); ids(c) != "signalling.memory.high" {
		t.Errorf("77%% with high raised: %q", ids(c))
	}
	// the service stopped: it holds no memory, the alarm ends (signalling.down says what is wrong), and the level starts again
	st.Kamailio.Active, st.Shmem = false, nil
	c, m := tr2.conditions(now, st, nil, nil)
	if !strings.Contains(strings.Join(m, ","), "signalling.memory.high") || strings.Contains(ids(c), "memory") || tr2.shmemLevel != 0 {
		t.Errorf("%v %v %d", m, ids(c), tr2.shmemLevel)
	}
	// running, but the reading failed: what was raised stays
	st = up()
	st.Shmem = nil
	if _, m := tr2.conditions(now, st, nil, nil); strings.Contains(strings.Join(m, ","), "signalling.memory") {
		t.Errorf("%v", m)
	}
}

func TestTheMemoryThresholdsAreExactAndTheDetailNamesNoChangingFigure(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	at := func(p int) []alarm.Condition {
		st.Shmem = &sigstatus.MemUsage{Used: int64(p) << 20, Total: 100 << 20, Percent: p}
		c, _ := tr.conditions(now, st, nil, nil)
		return c
	}
	for _, s := range []struct {
		p    int
		want string
	}{{80, "signalling.memory.high"}, {75, "signalling.memory.high"}, {74, ""}, {90, "signalling.memory.critical,signalling.memory.high"}, {85, "signalling.memory.critical,signalling.memory.high"}, {84, "signalling.memory.high"}} {
		if got := ids(at(s.p)); got != s.want {
			t.Errorf("%d%%: %q want %q", s.p, got, s.want)
		}
	}
	st.Shmem = &sigstatus.MemUsage{Used: 91 << 20, Total: 100 << 20, Percent: 91}
	d1 := at(91)[0].Detail
	st.Shmem = &sigstatus.MemUsage{Used: 91<<20 + 12345, Total: 100 << 20, Percent: 91}
	c, _ := tr.conditions(now, st, nil, nil)
	if c[0].Detail != d1 {
		t.Errorf("the detail changes with the bytes, and each change is written to disk: %q %q", d1, c[0].Detail)
	}
}

func TestCallsRefusedWithA503AreAnAlarmForAWhileAndEndedByTheHold(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Counters = map[string]int64{"rate_refused_source": 7, "cac_refused": 100, "emergency_refused_cap": 1}
	if c, _ := tr.conditions(now, st, nil, nil); ids(c) != "" {
		t.Fatalf("the baseline: %s", ids(c))
	}
	now = now.Add(30 * time.Second)
	st.Counters = map[string]int64{"rate_refused_source": 9, "cac_refused": 100, "cps_refused": 4, "emergency_refused_cap": 1}
	c, _ := tr.conditions(now, st, nil, nil)
	if ids(c) != "invite.ratelimited,invite.refused" || !strings.Contains(c[0].Detail, "cps_refused") || strings.Contains(c[0].Detail, "rate_") || !strings.Contains(c[1].Detail, "rate_refused_source") {
		t.Fatalf("%s %+v", ids(c), c)
	}
	first := c[0].Detail
	// a flood goes on: the detail does not change while it does (it is written to disk when it does), and the alarm is held from the last rise
	for i := 0; i < 5; i++ {
		now = now.Add(30 * time.Second)
		st.Counters["rate_refused_source"] += 1000
		st.Counters["cps_refused"] += 10
		if c, _ := tr.conditions(now, st, nil, nil); len(c) != 2 || c[0].Detail != first {
			t.Fatalf("round %d: %+v (was %q)", i, c, first)
		}
	}
	// an emergency refusal is its own alarm and does not make these
	st.Counters["emergency_refused_cap"] = 5
	now = now.Add(30 * time.Second)
	if c, _ := tr.conditions(now, st, nil, nil); !strings.Contains(ids(c), "emergency.refused") {
		t.Errorf("%s", ids(c))
	}
	// counters that cannot be read: the alarms in their hold stay (and are managed), and do not end early
	bad := st
	bad.CountersOK, bad.Counters = false, nil
	c, m := tr.conditions(now.Add(time.Minute), bad, nil, nil)
	if !strings.Contains(ids(c), "invite.refused") || !strings.Contains(strings.Join(m, ","), "invite.refused") {
		t.Errorf("%s %v", ids(c), m)
	}
	now = now.Add(refusalHold + time.Minute)
	if c, _ := tr.conditions(now, st, nil, nil); strings.Contains(ids(c), "invite.") {
		t.Errorf("after the hold: %s", ids(c))
	}
	// a restart: the counters start again, and what they say is all refusals since (a counter that is 3 after being 9000 counts 3)
	st.Counters = map[string]int64{"cac_refused": 3, "rate_refused_source": 0}
	if c, _ := tr.conditions(now, st, nil, nil); !strings.Contains(ids(c), "invite.refused") {
		t.Errorf("a restart with refusals since: %s", ids(c))
	}
	// a counter that wrapped to a negative number is a reset too
	now = now.Add(refusalHold + time.Minute)
	st.Counters = map[string]int64{"cac_refused": 50, "rate_refused_global": 5}
	tr.conditions(now, st, nil, nil)
	now = now.Add(30 * time.Second)
	st.Counters = map[string]int64{"cac_refused": 50, "rate_refused_global": -2000000000}
	if c, _ := tr.conditions(now, st, nil, nil); !strings.Contains(ids(c), "invite.ratelimited") {
		t.Errorf("a wrapped counter: %s", ids(c))
	}
	// a counter that was missing at the first look and appears later is a rise, not a baseline
	var tr3 sigTracker
	st = up()
	st.Counters = map[string]int64{"cac_refused": 1}
	tr3.conditions(now, st, nil, nil)
	st.Counters = map[string]int64{"cac_refused": 1, "cps_refused": 2}
	if c, _ := tr3.conditions(now, st, nil, nil); ids(c) != "invite.refused" {
		t.Errorf("a counter that was not in the table at the first look and appears (the table makes a counter at its first refusal): %s", ids(c))
	}
	// the hold survives a restart of the management service, with what the alarm said
	var tr2 sigTracker
	tr2.seed(now, []alarm.Alarm{{ID: "invite.refused", Detail: "refusals: cac_refused, cps_refused since 12:00:00Z"}})
	c, _ = tr2.conditions(now, up(), nil, nil)
	if len(c) != 1 || c[0].ID != "invite.refused" || !strings.Contains(c[0].Detail, "cac_refused, cps_refused") {
		t.Errorf("seeded: %+v", c)
	}
	// without a current status the alarm is not managed, so it is not cleared
	if _, m := tr2.conditions(now, sigstatus.Status{}, errors.New("no file"), nil); strings.Contains(strings.Join(m, ","), "invite.") {
		t.Errorf("%v", m)
	}
}

func TestACertificateThatIsNotValidYetIsAnAlarmAndAnExpiredOneIsNotAlsoNotYet(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	e := alarmEngine(t)
	var tr sigTracker
	st := up()
	st.CertsKnown = true
	st.Certs = []sigstatus.CertInfo{
		// the renewed certificate of the SBC, installed before its start date (or the clock is behind): peers refuse it, and the old one's expiry alarm would end
		{File: "/etc/osbc/tls/new.crt", Role: "certificate", Subject: "sbc", Fingerprint: "00000000000000d1", NotBefore: now.Add(36 * time.Hour), NotAfter: now.Add(400 * 24 * time.Hour)},
		{File: "/etc/osbc/tls/ok.crt", Role: "certificate", Subject: "ok", Fingerprint: "00000000000000d2", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(400 * 24 * time.Hour)},
		// a CA bundle with a root that starts later is fine: the others verify
		{File: "/etc/osbc/tls/ca.pem", Role: "ca", Subject: "later root", Fingerprint: "00000000000000d3", NotBefore: now.Add(24 * time.Hour), NotAfter: now.Add(3000 * 24 * time.Hour)},
		{File: "/etc/osbc/tls/ca.pem", Role: "ca", Subject: "root", Fingerprint: "00000000000000d5", NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(3000 * 24 * time.Hour)},
		// a status of an older helper has no start date: nothing is said of it
		{File: "/etc/osbc/tls/old.crt", Role: "certificate", Subject: "old", Fingerprint: "00000000000000d4", NotAfter: now.Add(400 * 24 * time.Hour)},
	}
	conds, managed := tr.conditions(now, st, nil, nil)
	if err := e.Sync(managed, conds); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range e.Active() {
		if strings.HasPrefix(a.ID, "tls.cert.") {
			got = append(got, a.ID+" "+a.Detail)
		}
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], "tls.cert.notyet ") || !strings.Contains(got[0], "new.crt") {
		t.Fatalf("%v", got)
	}
	// the start date comes: the alarm ends
	conds, managed = tr.conditions(now.Add(48*time.Hour), st, nil, nil)
	if err := e.Sync(managed, conds); err != nil || len(e.Active()) != 0 {
		t.Errorf("%v %+v", err, e.Active())
	}
}

func certAlarmsOf(t *testing.T, tr *sigTracker, e *alarm.Engine, now time.Time, certs ...sigstatus.CertInfo) map[string]string {
	t.Helper()
	st := up()
	st.CertsKnown, st.Certs = true, certs
	conds, managed := tr.conditions(now, st, nil, nil)
	if err := e.Sync(managed, conds); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, a := range e.Active() {
		if strings.HasPrefix(a.ID, "tls.cert.") {
			out[a.ID+"/"+a.Key] = a.Detail
		}
	}
	return out
}

func TestTheDatesOfACertificateAreJudgedInTheRightOrder(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	var tr sigTracker
	e := alarmEngine(t)
	cert := func(file, fp string, from, to time.Duration) sigstatus.CertInfo {
		return sigstatus.CertInfo{File: "/etc/osbc/tls/" + file, Role: "certificate", Subject: "", Fingerprint: fp, NotBefore: now.Add(from), NotAfter: now.Add(to)}
	}
	ids := func(m map[string]string) string {
		var out []string
		for k := range m {
			id, _, _ := strings.Cut(k, "/")
			out = append(out, id)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	// an inverted certificate (it ended before it began) is not "valid from": it never is
	if got := ids(certAlarmsOf(t, &tr, e, now, cert("inv.crt", "00000000000000e1", 40*day, -30*day))); got != "tls.cert.expired" {
		t.Errorf("inverted: %s", got)
	}
	// one with no fingerprint is unreadable, whatever its start date says
	if got := ids(certAlarmsOf(t, &tr, e, now, cert("nofp.crt", "", 2*day, 90*day))); got != "tls.cert.unreadable" {
		t.Errorf("no fingerprint: %s", got)
	}
	for _, word := range []string{sigstatus.PairMismatch, sigstatus.PairNoKey, sigstatus.PairNoBlock} {
		if got := ids(certAlarmsOf(t, &tr, e, now, sigstatus.CertInfo{File: "/etc/osbc/tls/p.crt", Role: "certificate", Error: word})); got != "tls.cert.pair" {
			t.Errorf("%s: %q", word, got)
		}
	}
	if got := ids(certAlarmsOf(t, &tr, e, now, sigstatus.CertInfo{File: "/etc/osbc/tls/err.crt", Role: "certificate", Error: "no certificate", NotBefore: now.Add(2 * day)})); got != "tls.cert.unreadable" {
		t.Errorf("an error with a start date: %s", got)
	}
	// a start date a few seconds ahead (a CA whose clock runs fast, a certificate installed at once) is nothing
	if got := ids(certAlarmsOf(t, &tr, e, now, cert("fresh.crt", "00000000000000e2", 30*time.Second, 90*day))); got != "" {
		t.Errorf("a start 30 s ahead: %s", got)
	}
	// the renewal: the old certificate was ending, the new file holds one that starts in two days: expiring ends, notyet is raised
	if got := ids(certAlarmsOf(t, &tr, e, now, cert("sbc.crt", "00000000000000a1", -300*day, 10*day))); got != "tls.cert.expiring" {
		t.Fatalf("before the renewal: %s", got)
	}
	m := certAlarmsOf(t, &tr, e, now, cert("sbc.crt", "00000000000000a2", 2*day, 400*day))
	if ids(m) != "tls.cert.notyet" {
		t.Fatalf("the renewal that is not valid yet: %v", m)
	}
	for _, d := range m {
		if !strings.Contains(d, "00000000000000a2") && !strings.Contains(d, "certificate") {
			t.Errorf("%q", d)
		}
		if strings.Contains(d, `""`) {
			t.Errorf("a certificate with no name is named by its fingerprint: %q", d)
		}
	}
	// a chain whose intermediate is the one that starts later: one alarm, for the intermediate
	chain := []sigstatus.CertInfo{cert("chain.crt", "00000000000000c1", -day, 90*day), cert("chain.crt", "00000000000000c2", 3*day, 900*day)}
	m = certAlarmsOf(t, &tr, e, now.Add(0), chain...)
	n := 0
	for k := range m {
		if strings.HasPrefix(k, "tls.cert.notyet/") && strings.HasSuffix(k, ":00000000000000c2") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%v", m)
	}
}

func TestACABundleIsJudgedByTheRootsThatAreValidNow(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	ca := func(fp string, from, to time.Duration) sigstatus.CertInfo {
		return sigstatus.CertInfo{File: "/etc/osbc/tls/carrier.pem", Role: "ca", Subject: "root", Fingerprint: fp, NotBefore: now.Add(from), NotAfter: now.Add(to)}
	}
	var tr sigTracker
	e := alarmEngine(t)
	// the old root ends in 10 days, the new one starts in 60: from day 10 to day 60 nothing in the file verifies
	m := certAlarmsOf(t, &tr, e, now, ca("00000000000000b1", -900*day, 10*day), ca("00000000000000b2", 60*day, 5000*day))
	if len(m) != 1 || !strings.HasPrefix(firstKey(m), "tls.cert.expiring/") {
		t.Errorf("a root that starts later does not make up for one that ends: %v", m)
	}
	// a bundle none of whose roots is valid yet
	tr = sigTracker{}
	e = alarmEngine(t)
	m = certAlarmsOf(t, &tr, e, now, ca("00000000000000b3", 30*day, 5000*day))
	if len(m) != 1 || !strings.HasPrefix(firstKey(m), "tls.cert.notyet/") || !strings.Contains(m[firstKey(m)], "CA file") {
		t.Errorf("%v", m)
	}
	// a bundle with a good root and one that starts later: nothing
	tr = sigTracker{}
	e = alarmEngine(t)
	if m = certAlarmsOf(t, &tr, e, now, ca("00000000000000b4", -day, 4000*day), ca("00000000000000b5", 30*day, 5000*day)); len(m) != 0 {
		t.Errorf("%v", m)
	}
}

func firstKey(m map[string]string) string {
	for k := range m {
		return k
	}
	return ""
}

// A call the license has no room for is lost traffic like any refused one, and an emergency call among them is its own alarm.
func TestCallsRefusedForTheLicenseAreAlarms(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	st := up()
	st.Counters = map[string]int64{"license_refused": 0, "license_refused_emergency": 0}
	tr.conditions(now, st, nil, nil)
	st.Counters = map[string]int64{"license_refused": 1, "license_refused_emergency": 1}
	c, _ := tr.conditions(now.Add(30*time.Second), st, nil, nil)
	if got := ids(c); !strings.Contains(got, "emergency.refused") || !strings.Contains(got, "invite.refused") {
		t.Errorf("%s %+v", got, c)
	}
}

// The reaper runs once a minute and its result is seen for a part of it: the alarm stays from one run to the next, and ends when no run says it any more.
func TestAnAlarmSaysThatReleasedSessionsAreStillInTheRelay(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var tr sigTracker
	at := func(d time.Duration, stuck, relay bool) bool {
		s := up()
		s.ReaperStuck = stuck
		s.Dialogs = &sigstatus.DialogsInfo{Time: t0.Add(d), Count: 1}
		if !relay {
			s.Relay = sigstatus.Service{}
		}
		c, _ := tr.conditions(t0.Add(d), s, nil, nil)
		return strings.Contains(ids(c), "media.sessions.stuck")
	}
	for i, c := range []struct {
		at           time.Duration
		stuck, relay bool
		want         bool
	}{{0, false, true, false}, {time.Minute, true, true, true}, {2 * time.Minute, false, true, true}, {5 * time.Minute, false, true, false}, {6 * time.Minute, true, true, true}, {7 * time.Minute, false, false, false}} {
		if got := at(c.at, c.stuck, c.relay); got != c.want {
			t.Errorf("%d: %v", i, got)
		}
	}
}

func TestSessionsThatTheReaperKeepsInDoubtAreAnAlarm(t *testing.T) {
	var tr sigTracker
	for _, kept := range []bool{false, true, false} {
		s := up()
		s.ReaperKept = kept
		c, managed := tr.conditions(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), s, nil, nil)
		if strings.Contains(ids(c), "media.sessions.unproven") != kept || !slices.Contains(managed, "media.sessions.unproven") {
			t.Errorf("%v: %v %v", kept, ids(c), managed)
		}
	}
}

// The alarm of the sessions that stay is one of those that only a current status speaks for, and it ends on a host whose relay is gone.
func TestTheAlarmOfUnprovenSessionsEndsWithTheRelay(t *testing.T) {
	if !hasID(signallingIDs, "media.sessions.unproven") {
		t.Error("media.sessions.unproven is not among the alarms of the status")
	}
	var tr sigTracker
	st := up()
	st.Relay.Present, st.Relay.Active = false, false
	if _, managed := tr.conditions(time.Now(), st, nil, nil); !slices.Contains(managed, "media.sessions.unproven") {
		t.Errorf("an alarm raised before the relay went away never ends: %v", managed)
	}
}
