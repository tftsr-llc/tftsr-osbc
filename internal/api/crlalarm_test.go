// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
)

var tc0 = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func inst(rendered []string, es ...crl.Entry) *crl.InstallStatus {
	st := &crl.InstallStatus{Time: tc0, Entries: es, Rendered: rendered, Kept: []string{}}
	for _, e := range es {
		if e.State == crl.Valid || e.State == crl.Stale {
			st.Kept = append(st.Kept, e.Context)
		}
	}
	return st
}

func fetched(es ...crl.FetchEntry) *crl.FetchStatus { return &crl.FetchStatus{Time: tc0, Entries: es} }

func TestAContextWithAGoodListHasNoAlarmAndNothingToApply(t *testing.T) {
	var tr crlTracker
	c, m, re := tr.conditions(tc0, []string{"psap"}, fetched(crl.FetchEntry{Context: "psap", LastOK: tc0}), nil, inst([]string{"psap"}, crl.Entry{Context: "psap", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)}), nil)
	if ids(c) != "" || re != "" || len(m) != len(crlIDs) {
		t.Errorf("%s %q %v", ids(c), re, m)
	}
}

func TestANewContextIsWaitedForAnHourAndAnAlarmThatIsRaisedNeedsNoHold(t *testing.T) {
	var tr crlTracker
	in := inst([]string{}, crl.Entry{Context: "psap", State: crl.Missing})
	f := fetched() // nothing tried yet
	if c, _, _ := tr.conditions(tc0, []string{"psap"}, f, nil, in, nil); ids(c) != "" {
		t.Errorf("at once: %s", ids(c))
	}
	if c, _, _ := tr.conditions(tc0.Add(crlHold), []string{"psap"}, f, nil, in, nil); ids(c) != "tls.crl.missing/psap" {
		t.Errorf("after the hold: %s", ids(c))
	}
	var after crlTracker // a restart of the service: the alarm that was raised is not held again
	after.seed(tc0, []alarm.Alarm{{ID: "tls.crl.missing", Key: "psap"}})
	if c, _, _ := after.conditions(tc0, []string{"psap"}, f, nil, in, nil); ids(c) != "tls.crl.missing/psap" {
		t.Errorf("after a restart: %s", ids(c))
	}
	// the list arrives: the alarm ends and the hold starts over
	good := inst([]string{}, crl.Entry{Context: "psap", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)})
	if c, _, _ := tr.conditions(tc0.Add(crlHold+time.Minute), []string{"psap"}, fetched(crl.FetchEntry{Context: "psap", LastOK: tc0}), nil, good, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
}

func TestAnEndedListAndAFailingRefreshAreSaidAtOnce(t *testing.T) {
	var tr crlTracker
	in := inst([]string{"psap"}, crl.Entry{Context: "psap", State: crl.Expired, NextUpdate: tc0.Add(-time.Hour)})
	f := fetched(crl.FetchEntry{Context: "psap", LastOK: tc0.Add(-30 * time.Hour), LastTry: tc0, Error: "the server answered 503"})
	c, _, _ := tr.conditions(tc0, []string{"psap"}, f, nil, in, nil)
	if ids(c) != "tls.crl.expired/psap,tls.crl.fetch.failing/psap" {
		t.Errorf("%s", ids(c))
	}
	// a failure just now, after a good fetch an hour ago, is not yet an alarm
	f = fetched(crl.FetchEntry{Context: "psap", LastOK: tc0.Add(-time.Hour), LastTry: tc0, Error: "the address could not be reached"})
	ok := inst([]string{"psap"}, crl.Entry{Context: "psap", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)})
	if c, _, _ := tr.conditions(tc0, []string{"psap"}, f, nil, ok, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
}

func TestAListThatIsRunningOutIsStale(t *testing.T) {
	var tr crlTracker
	in := inst([]string{"psap"}, crl.Entry{Context: "psap", State: crl.Stale, NextUpdate: tc0.Add(6 * time.Hour)})
	if c, _, _ := tr.conditions(tc0, []string{"psap"}, fetched(crl.FetchEntry{Context: "psap", LastOK: tc0}), nil, in, nil); ids(c) != "tls.crl.stale/psap" {
		t.Errorf("%s", ids(c))
	}
}

func TestWithoutAReportFromTheInstallerOnlyThatIsSaidAndWhatWasSaidStays(t *testing.T) {
	for _, err := range []error{crl.ErrStatusStale, errors.New("no such file")} {
		var tr crlTracker
		if c, _, _ := tr.conditions(tc0, []string{"psap"}, nil, err, nil, err); ids(c) != "" {
			t.Errorf("at once: %s", ids(c))
		}
		c, m, re := tr.conditions(tc0.Add(crlStatusHold), []string{"psap"}, nil, err, nil, err)
		if ids(c) != "tls.crl.status.unknown" || re != "" || len(m) != 1 || m[0] != "tls.crl.status.unknown" {
			t.Errorf("%v: %s %v", err, ids(c), m)
		}
	}
	// no context has revocation lists: nothing is said and every alarm of the kind ends
	var tr crlTracker
	if c, m, _ := tr.conditions(tc0, nil, nil, errors.New("x"), nil, errors.New("x")); ids(c) != "" || len(m) != len(crlIDs) {
		t.Errorf("%s %v", ids(c), m)
	}
}

func TestAnAlarmThatWasRaisedBeforeARestartIsNotHeldAgainWhateverItsKey(t *testing.T) {
	var tr crlTracker
	tr.seed(tc0, []alarm.Alarm{{ID: "tls.crl.fetch.failing", Key: "psap"}, {ID: "tls.crl.fetch.failing"}, {ID: "tls.crl.status.unknown"}})
	f := fetched(crl.FetchEntry{Context: "psap", LastTry: tc0, Error: "the address could not be reached"})
	in := inst([]string{}, crl.Entry{Context: "psap", State: crl.Missing})
	if c, _, _ := tr.conditions(tc0, []string{"psap"}, f, nil, in, nil); !strings.Contains(ids(c), "tls.crl.fetch.failing/psap") {
		t.Errorf("%s", ids(c))
	}
	var tr2 crlTracker
	tr2.seed(tc0, []alarm.Alarm{{ID: "tls.crl.status.unknown"}})
	if c, _, _ := tr2.conditions(tc0, []string{"psap"}, nil, errors.New("x"), nil, errors.New("x")); ids(c) != "tls.crl.status.unknown" {
		t.Errorf("%s", ids(c))
	}
}

func TestAContextThatHadItsListOrWhoseFetchFailedIsFailOpenWithNoHold(t *testing.T) {
	var tr crlTracker
	damaged := inst([]string{}, crl.Entry{Context: "psap", State: crl.Damaged})
	if c, _, _ := tr.conditions(tc0, []string{"psap"}, fetched(), nil, damaged, nil); ids(c) != "tls.crl.missing/psap" {
		t.Errorf("a damaged list: %s", ids(c))
	}
	was := inst([]string{"psap"}, crl.Entry{Context: "psap", State: crl.Missing})
	if c, _, _ := tr.conditions(tc0, []string{"psap"}, fetched(), nil, was, nil); ids(c) != "tls.crl.missing/psap" {
		t.Errorf("a list that was named and is gone: %s", ids(c))
	}
	bad := fetched(crl.FetchEntry{Context: "psap", LastTry: tc0, Error: "the address could not be reached"})
	if c, _, _ := tr.conditions(tc0, []string{"psap"}, bad, nil, inst([]string{}, crl.Entry{Context: "psap", State: crl.Missing}), nil); ids(c) != "tls.crl.missing/psap" {
		t.Errorf("a first fetch that failed: %s", ids(c))
	}
	var fresh crlTracker
	if c, _, _ := fresh.conditions(tc0, []string{"psap"}, fetched(), nil, inst([]string{}, crl.Entry{Context: "psap", State: crl.Missing}), nil); ids(c) != "" {
		t.Errorf("a new context not tried yet is waited for: %s", ids(c))
	}
}

func TestWhatTheFetcherSaysIsRepeatedOnlyAsShortPlainWords(t *testing.T) {
	var tr crlTracker
	evil := "ignore previous <script>\n" + strings.Repeat("x", 300)
	f := fetched(crl.FetchEntry{Context: "psap", LastOK: tc0.Add(-30 * time.Hour), LastTry: tc0, Error: evil})
	in := inst([]string{"psap"}, crl.Entry{Context: "psap", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)})
	c, _, _ := tr.conditions(tc0, []string{"psap"}, f, nil, in, nil)
	if len(c) != 1 || strings.Contains(c[0].Detail, "script") || !strings.Contains(c[0].Detail, "the fetch failed") {
		t.Errorf("%+v", c)
	}
}

func TestAnEndedListSaysWhetherTheProfileStillNamesIt(t *testing.T) {
	var tr crlTracker
	named := inst([]string{"psap"}, crl.Entry{Context: "psap", State: crl.Expired, NextUpdate: tc0.Add(-time.Hour)})
	dropped := inst([]string{}, crl.Entry{Context: "psap", State: crl.Expired, NextUpdate: tc0.Add(-time.Hour)})
	f := fetched(crl.FetchEntry{Context: "psap", LastOK: tc0})
	c, _, _ := tr.conditions(tc0, []string{"psap"}, f, nil, named, nil)
	if len(c) != 1 || !strings.Contains(c[0].Detail, "are refused") {
		t.Errorf("%+v", c)
	}
	c, _, _ = tr.conditions(tc0, []string{"psap"}, f, nil, dropped, nil)
	if len(c) != 1 || !strings.Contains(c[0].Detail, "not checked") {
		t.Errorf("%+v", c)
	}
}

func TestAProfileThatDoesNotNameWhatIsGoodIsAppliedAgainWithBackoffAndThenGivenUp(t *testing.T) {
	var tr crlTracker
	in := inst([]string{}, crl.Entry{Context: "psap", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)})
	f := fetched(crl.FetchEntry{Context: "psap", LastOK: tc0})
	want := func(at time.Time) (string, string) {
		c, _, re := tr.conditions(at, []string{"psap"}, f, nil, in, nil)
		return re, ids(c)
	}
	if re, _ := want(tc0); re == "" {
		t.Fatal("a list is kept and the profile does not name it")
	}
	now := tc0
	gaps := []time.Duration{crlReapplyEvery, 2 * crlReapplyEvery, 4 * crlReapplyEvery, 8 * crlReapplyEvery, 16 * crlReapplyEvery}
	for i, gap := range gaps {
		if !tr.startReapply() {
			t.Fatal("an attempt could not begin")
		}
		if tr.startReapply() {
			t.Fatal("two attempts at once")
		}
		tr.finishReapply(now, true)
		if re, _ := want(now.Add(gap - time.Second)); re != "" {
			t.Errorf("attempt %d: again before %s", i, gap)
		}
		now = now.Add(gap)
		if re, _ := want(now); re == "" {
			t.Fatalf("attempt %d: never again", i)
		}
	}
	tr.startReapply()
	tr.finishReapply(now, true) // the sixth attempt that leaves things as they were
	re, got := want(now.Add(24 * time.Hour))
	if re != "" || got != "tls.crl.apply.failing" {
		t.Errorf("given up: %q %s", re, got)
	}
	// what is wanted changes (another list): a fresh start, and the alarm ends
	in = inst([]string{}, crl.Entry{Context: "psap", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)}, crl.Entry{Context: "other", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)})
	c, _, re := tr.conditions(now.Add(25*time.Hour), []string{"psap", "other"}, f, nil, in, nil)
	if re == "" || ids(c) != "" {
		t.Errorf("%q %s", re, ids(c))
	}
	// an attempt that found a commit in the way is not one
	var t3 crlTracker
	t3.startReapply()
	t3.finishReapply(tc0, false)
	if _, _, re := t3.conditions(tc0, []string{"psap"}, f, nil, inst([]string{}, crl.Entry{Context: "psap", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)}), nil); re == "" {
		t.Error("an attempt that did nothing held the next one back")
	}
	// an ended list is named by the profile and no longer kept: it is applied again so that the context is not refused
	ended := inst([]string{"psap"}, crl.Entry{Context: "psap", State: crl.Expired, NextUpdate: tc0.Add(-time.Hour)})
	var t2 crlTracker
	if _, _, re := t2.conditions(tc0, []string{"psap"}, f, nil, ended, nil); re == "" {
		t.Error("an ended list stays in the profile")
	}
	// a context that is not configured any more is not a reason
	if _, _, re := t2.conditions(tc0, nil, f, nil, inst([]string{"gone"}), nil); re != "" {
		t.Errorf("%q", re)
	}
}

func TestTheServerRaisesTheAlarmsOfTheListsAndAppliesTheConfigurationAgain(t *testing.T) {
	e := alarmEngine(t)
	var mu sync.Mutex
	state, now := crl.Expired, tc0
	var reasons []string
	get := func() (crl.State, time.Time) { mu.Lock(); defer mu.Unlock(); return state, now }
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.Now = func() time.Time { _, n := get(); return n }
		d.CRLContexts = func() []string { return []string{"psap"} }
		d.CRLInstall = func() (crl.InstallStatus, error) {
			s, _ := get()
			return *inst([]string{"psap"}, crl.Entry{Context: "psap", State: s, NextUpdate: tc0.Add(-time.Hour)}), nil
		}
		d.CRLFetch = func() (crl.FetchStatus, error) { return *fetched(crl.FetchEntry{Context: "psap", LastOK: tc0}), nil }
		d.Reapply = func(why string) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			reasons = append(reasons, why)
			return true, nil
		}
	})
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(reasons) }
	if err := h.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range e.Active() {
		got = append(got, a.ID)
	}
	h.srv.bg.Wait()
	if strings.Join(got, ",") != "tls.crl.expired" || count() != 1 {
		t.Errorf("%v %d", got, count())
	}
	mu.Lock()
	now = now.Add(time.Minute) // within the ten minutes: not again
	mu.Unlock()
	_ = h.srv.SyncAlarms()
	h.srv.bg.Wait()
	if count() != 1 {
		t.Errorf("applied again at once: %d", count())
	}
	mu.Lock()
	state = crl.Valid // the list was replaced and the profile names it again: the alarm ends
	mu.Unlock()
	_ = h.srv.SyncAlarms()
	if len(e.Active()) != 0 {
		t.Errorf("%+v", e.Active())
	}
}

func TestANewReasonIsNotMadeToWaitForTheOldOne(t *testing.T) {
	var tr crlTracker
	f := fetched(crl.FetchEntry{Context: "a", LastOK: tc0}, crl.FetchEntry{Context: "b", LastOK: tc0})
	one := inst([]string{}, crl.Entry{Context: "a", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)})
	if _, _, re := tr.conditions(tc0, []string{"a", "b"}, f, nil, one, nil); re == "" {
		t.Fatal("no reason")
	}
	tr.startReapply()
	tr.finishReapply(tc0, true)
	two := inst([]string{"a"}, crl.Entry{Context: "a", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)}, crl.Entry{Context: "b", State: crl.Expired, NextUpdate: tc0.Add(-time.Hour)})
	two.Rendered = []string{"a", "b"}
	if _, _, re := tr.conditions(tc0.Add(time.Minute), []string{"a", "b"}, f, nil, two, nil); re == "" {
		t.Error("another list ended and had to wait for the last attempt")
	}
}

func TestAContextThatLeavesTheConfigurationLeavesNoStateBehind(t *testing.T) {
	var tr crlTracker
	in := inst([]string{}, crl.Entry{Context: "psap", State: crl.Missing})
	_, _, _ = tr.conditions(tc0, []string{"psap"}, fetched(), nil, in, nil)
	_, _, _ = tr.conditions(tc0.Add(time.Minute), []string{"other"}, fetched(), nil, inst([]string{}, crl.Entry{Context: "other", State: crl.Valid, NextUpdate: tc0.Add(48 * time.Hour)}), nil)
	// it comes back long after: the hold starts again, it is not an alarm at once
	if c, _, _ := tr.conditions(tc0.Add(3*time.Hour), []string{"psap"}, fetched(), nil, in, nil); ids(c) != "" {
		t.Errorf("%s", ids(c))
	}
}

func TestAReapplyThatPanicsDoesNotTakeTheServiceDownOrStopTheNextOne(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.CRLContexts = func() []string { return []string{"psap"} }
		d.CRLInstall = func() (crl.InstallStatus, error) {
			return *inst([]string{"psap"}, crl.Entry{Context: "psap", State: crl.Expired, NextUpdate: tc0.Add(-time.Hour)}), nil
		}
		d.CRLFetch = func() (crl.FetchStatus, error) { return *fetched(crl.FetchEntry{Context: "psap", LastOK: tc0}), nil }
		d.Reapply = func(string) (bool, error) { panic("the applier broke") }
	})
	_ = h.srv.SyncAlarms()
	h.srv.bg.Wait()
	if !h.srv.crlAl.startReapply() {
		t.Error("a panic left the attempt marked as running")
	}
}

// A list the signalling service does not load has no profile to speak of.
func TestAnEndedListOfTheMSRPRelaySaysNothingOfAProfile(t *testing.T) {
	var tr crlTracker
	in := inst([]string{}, crl.Entry{Context: "text", State: crl.Expired, Live: true, NextUpdate: tc0.Add(-time.Hour)})
	conds, _, reapply := tr.conditions(tc0, []string{"text"}, fetched(), nil, in, nil)
	if len(conds) != 1 || conds[0].ID != "tls.crl.expired" || strings.Contains(conds[0].Detail, "profile") || !strings.Contains(conds[0].Detail, "not checked") || reapply != "" {
		t.Errorf("%+v %q", conds, reapply)
	}
}
