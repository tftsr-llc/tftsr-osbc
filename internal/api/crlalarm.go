// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/crl"
)

// The alarms about the certificate revocation lists, from what osbc-crl publishes (the fetcher's state and the installer's) and the contexts of the running
// configuration that name addresses for lists.
const (
	// crlHold is how long a context may be without a list before that is an alarm: a new context, or a boot, has its first list within the hour.
	crlHold = time.Hour
	// crlFailingAfter is how long a context's refresh may have failed, since the last list that came, before that is an alarm (two refreshes missed).
	crlFailingAfter = 12 * time.Hour
	// crlStatusHold is how long the installer may not report before that is an alarm (its state is believed for 30 minutes already).
	crlStatusHold = 5 * time.Minute
	// crlReapplyEvery is the least time between two attempts to make the running configuration live again for the lists; it doubles with every attempt that
	// leaves things as they were, up to crlReapplyMax, and after crlReapplyTries the attempts stop and tls.crl.apply.failing says so.
	crlReapplyEvery = 10 * time.Minute
	crlReapplyMax   = 6 * time.Hour
	crlReapplyTries = 6
)

// crlIDs are the alarms about the lists.
var crlIDs = []string{"tls.crl.missing", "tls.crl.stale", "tls.crl.expired", "tls.crl.fetch.failing", "tls.crl.status.unknown", "tls.crl.apply.failing"}

// crlTracker holds what the alarms need beyond one reading: since when a context has had no list, and when the configuration was last applied again.
type crlTracker struct {
	mu         sync.Mutex
	since      map[string]time.Time // context (or "" for the report of the installer) -> the first reading of a condition that waits for the hold
	raised     map[string]bool      // alarms raised before this run of the service: not held again
	lastTry    time.Time            // when the configuration was last applied again for the lists
	sig        string               // what the last attempt was for (the lists that are good and the lists the profile names)
	tries      int                  // attempts in a row that left things as they were
	wanted     string               // what the present readings want applied (the same form as sig)
	seeded     bool                 // seed has run
	seededOCSP bool                 // seedOCSP has run
	flying     bool                 // an attempt is running
}

// prune forgets what was counted for a context that is not configured any more (it starts again, with its hold, if it comes back).
func (t *crlTracker) prune(contexts []string) {
	for _, m := range []map[string]time.Time{t.since} {
		for k := range m {
			if i := strings.IndexByte(k, '/'); i >= 0 && i+1 < len(k) && !contains(contexts, k[i+1:]) {
				delete(m, k)
			}
		}
	}
	for k := range t.raised {
		if i := strings.IndexByte(k, '/'); i >= 0 && i+1 < len(k) && !contains(contexts, k[i+1:]) {
			delete(t.raised, k)
		}
	}
}

// seed learns the alarms that are raised, once, after a start (an alarm raised before it is not held again).
func (t *crlTracker) seed(_ time.Time, active []alarm.Alarm) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seeded {
		return
	}
	t.seeded = true
	if t.raised == nil {
		t.raised = map[string]bool{}
	}
	for _, a := range active {
		if strings.HasPrefix(a.ID, "tls.crl.") && a.ID != "tls.crl.apply.failing" {
			t.raised[a.ID+"/"+a.Key] = true
		}
	}
}

// held says whether the condition named has lasted for the hold (or was an alarm already); it starts counting at the first reading.
func (t *crlTracker) held(now time.Time, id, key string, on bool) bool {
	return t.heldFor(now, id, key, on, crlHold)
}

func (t *crlTracker) heldFor(now time.Time, id, key string, on bool, hold time.Duration) bool {
	k := id + "/" + key
	if !on {
		delete(t.since, k)
		delete(t.raised, k)
		return false
	}
	if t.raised[k] {
		return true
	}
	if t.since == nil {
		t.since = map[string]time.Time{}
	}
	first, ok := t.since[k]
	if !ok {
		t.since[k] = now
		first = now
	}
	return now.Sub(first) >= hold
}

// conditions makes the alarms of the contexts (those of the running configuration that have addresses for lists), and says, in reapply, why the running
// configuration is to be made live again: what the profile names is not what is good now (a list kept that it does not name, or a list that has ended and
// is still named, which refuses the context's peers). managed is every alarm of this kind: with nothing to say about them they end.
func (t *crlTracker) conditions(now time.Time, contexts []string, f *crl.FetchStatus, ferr error, in *crl.InstallStatus, ierr error) (conds []alarm.Condition, managed []string, reapply string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(contexts) == 0 {
		t.since, t.raised, t.sig, t.tries, t.wanted = nil, nil, "", 0, ""
		return nil, append(managed, crlIDs...), ""
	}
	if ierr != nil {
		// Only this is said, and the alarms about the contexts stay as they were: what an installer that does not report last said is not known to be over.
		managed = []string{"tls.crl.status.unknown"}
		if t.heldFor(now, "tls.crl.status.unknown", "", true, crlStatusHold) {
			conds = append(conds, alarm.Condition{ID: "tls.crl.status.unknown", Detail: "the installer of the revocation lists does not report (" + crlErrClass(ierr) + "): a list that has ended would not be noticed"})
		}
		return conds, managed, ""
	}
	managed = append(managed, crlIDs...)
	t.held(now, "tls.crl.status.unknown", "", false)
	t.prune(contexts)
	entries := map[string]crl.Entry{}
	for _, e := range in.Entries {
		entries[e.Context] = e
	}
	fetches := map[string]crl.FetchEntry{}
	if ferr == nil && f != nil {
		for _, e := range f.Entries {
			fetches[e.Context] = e
		}
	}
	configured := map[string]bool{}
	for _, c := range contexts {
		configured[c] = true
		e, have := entries[c]
		fe := fetches[c]
		missing := !have || e.State == crl.Missing || e.State == crl.Damaged
		// A context that has had its list (the profile names it, or the kept file is damaged) or whose fetch failed has no hold: it is fail-open now and the alarm
		// says so. Only a new context whose first list has not had its time (an hour) is waited for.
		sure := missing && (e.State == crl.Damaged || fe.Error != "" || contains(in.Rendered, c))
		if sure || t.held(now, "tls.crl.missing", c, missing) {
			why := "no list is kept for it"
			if have && e.State == crl.Damaged {
				why = "the list that is kept cannot be read"
			}
			conds = append(conds, alarm.Condition{ID: "tls.crl.missing", Key: c, Detail: fmt.Sprintf("TLS context %s: %s, so its peers' certificates are not checked for revocation%s", c, why, fetchWhy(fe))})
		}
		switch {
		case have && e.State == crl.Expired:
			now := "its peers are not checked for revocation (the list is dropped from the profile)"
			if e.Live {
				now = "its peers are not checked for revocation"
			}
			if contains(in.Rendered, c) {
				now = "the profile still names it, so its peers are refused until the profile is applied again or a new list is installed"
			}
			conds = append(conds, alarm.Condition{ID: "tls.crl.expired", Key: c, Detail: fmt.Sprintf("TLS context %s: its list ended %s: %s", c, e.NextUpdate.UTC().Format("2006-01-02 15:04Z"), now)})
		case have && e.State == crl.Stale:
			conds = append(conds, alarm.Condition{ID: "tls.crl.stale", Key: c, Detail: fmt.Sprintf("TLS context %s: its list ends %s and the refresh has not brought a new one", c, e.NextUpdate.UTC().Format("2006-01-02 15:04Z"))})
		}
		// a context whose first fetch has not worked has the hold of a new context; one that worked before and has not for 12 hours is said at once
		failing := fe.Error != "" && (fe.LastOK.IsZero() || now.Sub(fe.LastOK) >= crlFailingAfter)
		if failing && !fe.LastOK.IsZero() || t.held(now, "tls.crl.fetch.failing", c, failing && fe.LastOK.IsZero()) {
			conds = append(conds, alarm.Condition{ID: "tls.crl.fetch.failing", Key: c, Detail: fmt.Sprintf("TLS context %s: %s", c, plain(fe.Error))})
		}
	}
	if (ferr != nil || f == nil) && t.held(now, "tls.crl.fetch.failing", "", true) {
		conds = append(conds, alarm.Condition{ID: "tls.crl.fetch.failing", Detail: "the fetcher of the revocation lists does not report (" + crlErrClass(ferr) + ")"})
	} else if ferr == nil && f != nil {
		t.held(now, "tls.crl.fetch.failing", "", false)
	}
	reapply = reapplyReason(configured, in)
	if reapply == "" {
		t.sig, t.tries, t.wanted, t.lastTry = "", 0, "", time.Time{}
		return conds, managed, ""
	}
	if t.sig != reapply { // what is wanted changed: a fresh start, with no wait for the attempt that was for something else
		t.sig, t.tries, t.lastTry = reapply, 0, time.Time{}
	}
	t.wanted = reapply
	if t.tries >= crlReapplyTries {
		conds = append(conds, alarm.Condition{ID: "tls.crl.apply.failing", Detail: fmt.Sprintf("the running configuration was applied again %d times for the revocation lists and is still not what the lists need: %s", t.tries, reapply)})
		return conds, managed, ""
	}
	wait := crlReapplyEvery
	if t.tries > 1 {
		wait <<= t.tries - 1
	}
	if wait > crlReapplyMax || wait <= 0 {
		wait = crlReapplyMax
	}
	if t.flying || (!t.lastTry.IsZero() && now.Sub(t.lastTry) < wait) {
		return conds, managed, ""
	}
	return conds, managed, reapply
}

// startReapply says whether an attempt may begin (none is running), and marks it as running.
func (t *crlTracker) startReapply() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.flying {
		return false
	}
	t.flying = true
	return true
}

// finishReapply records an attempt that ran (done: it did something, or failed; not one that found a commit in the way).
func (t *crlTracker) finishReapply(now time.Time, done bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.flying = false
	if done {
		t.lastTry = now
		t.tries++ // reset when what is wanted changes or is met
	}
}

var plainRe = regexp.MustCompile(`^[A-Za-z0-9 ,.:()'-]{1,120}$`)

// plain is what the fetcher says of a failure, when it is short plain words (it is the fetcher's, which does not run as root): anything else is not repeated.
func plain(s string) string {
	if plainRe.MatchString(s) {
		return s
	}
	return "the fetch failed"
}

func crlErrClass(err error) string {
	if errors.Is(err, crl.ErrStatusStale) {
		return "the state is old"
	}
	return "the state cannot be read"
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func fetchWhy(fe crl.FetchEntry) string {
	if fe.Error != "" {
		return " (" + plain(fe.Error) + ")"
	}
	return ""
}

// reapplyReason compares what the profile was rendered to name with the lists that are good, for the contexts that are configured.
func reapplyReason(configured map[string]bool, in *crl.InstallStatus) string {
	set := func(l []string) []string {
		var out []string
		for _, c := range l {
			if configured[c] {
				out = append(out, c)
			}
		}
		sort.Strings(out)
		return out
	}
	kept, rendered := set(in.Kept), set(in.Rendered)
	if fmt.Sprint(kept) == fmt.Sprint(rendered) {
		return ""
	}
	return fmt.Sprintf("the revocation lists that are good (%v) are not the ones the profile names (%v)", kept, rendered)
}

// crlConditions reads what osbc-crl published and makes the alarms; reapply says why the running configuration is to be made live again.
func (s *Server) crlConditions() (conds []alarm.Condition, managed []string, reapply string) {
	now := s.deps.Now()
	var f *crl.FetchStatus
	var ferr error
	if s.deps.CRLFetch != nil {
		v, err := s.deps.CRLFetch()
		if err == nil {
			f = &v
		}
		ferr = err
	}
	var in *crl.InstallStatus
	v, ierr := s.deps.CRLInstall()
	if ierr == nil {
		in = &v
	}
	s.crlAl.seed(now, s.deps.Alarms.Active())
	return s.crlAl.conditions(now, s.deps.CRLContexts(), f, ferr, in, ierr)
}

// reapplyForLists makes the running configuration live again, in the background (the apply takes as long as a restart and can wait behind a commit, and the
// alarms must not wait for it), one attempt at a time.
func (s *Server) reapplyForLists(why string) {
	if s.deps.Reapply == nil || !s.crlAl.startReapply() {
		return
	}
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		done := false
		defer func() {
			if r := recover(); r != nil { // an applier that breaks must not take the service down with it, or leave the attempt marked as running
				s.deps.Logf("api: applying the running configuration again for the revocation lists broke: %v", r)
				done = true
			}
			s.crlAl.finishReapply(s.deps.Now(), done)
		}()
		ok, err := s.deps.Reapply(why)
		done = ok || err != nil
		if err != nil {
			s.deps.Logf("api: the running configuration was not applied again for the revocation lists: %v", err)
		} else if ok {
			s.deps.Logf("api: the running configuration was applied again: %s", why)
		}
	}()
}
